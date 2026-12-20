# zcash-paymaster

`zcash-paymaster` is a protocol-level Private Paymaster for gasless Zcash Shielded Asset (ZSA) transfers built on [ZIP 374 (PCZT)](https://zips.z.cash/zip-0374), [ZIP 226](https://zips.z.cash/zip-0226) / [ZIP 227](https://zips.z.cash/zip-0227), and [ZIP 317](https://zips.z.cash/zip-0317). A user holding only private ZSA (`0 ZEC`) and a relayer co-construct one atomic shielded transaction in which the user pays the relayer a fee in ZSA while the relayer supplies native ZEC for the network fee, without smart contracts or centralized exchange onboarding.

![Gasless ZSA Paymaster Demo](assets/demo.gif)

---

## 1. Project & Team

- **Project Name:** `zcash-paymaster` 
- **Event & Category:** Zcash Build Weekend 2026 — **Category VI — Developer Tools & Infrastructure**
- **Target Audience:** Zcash wallet developers, ZSA issuers/integrators, and users who receive shielded ZSA tokens with `0 ZEC` and need to transact without acquiring native ZEC through a KYC exchange.
- **License:** MIT — see [LICENSE](LICENSE).

| Team Member | Role |
|---|---|
| `[Kabzakiruly Suiinbaiissaui]` | Protocol design, Go implementation, security testing, documentation |

*(Private contact details are submitted separately via the official form; no personal phone numbers or email addresses are stored in this repository.)*

---

## 2. Problem & Solution

### Problem

Under [ZIP 226](https://zips.z.cash/zip-0226) / [ZIP 227](https://zips.z.cash/zip-0227), users can hold private Zcash Shielded Assets (such as shielded `USDC`), while [ZIP 317](https://zips.z.cash/zip-0317) requires every transaction to pay a network fee in native `ZEC` proportional to logical action count (`max(2, actions) * 5,000 zatoshi`). A wallet holding `100 USDC` and `0 ZEC` cannot spend its balance without first obtaining native ZEC from an exchange or faucet.

### What Works Now

- **Pure Go core (`Go 1.22+`, zero external Go dependencies)** across 7 packages (`pkg/pczt`, `internal/notepool`, `internal/mempool`, `internal/relayer`, `internal/rustbridge`, `cmd/relayer`, `cmd/client`).
- **Real `librustzcash` PCZT + Halo 2 sidecar (`rust-pczt-bridge/`):** Isolated Rust binary (`pczt 0.11.0`, `orchard 0.17.0`, `zcash_primitives 0.32.1`, zero CGo — JSON over `stdin`/`stdout`) executing a 2-party Orchard v5 PCZT flow (`Creator` -> `Constructor` -> `IoFinalizer` -> Halo 2 `Prover` -> RedPallas `Signer` -> `SpendFinalizer` -> `TransactionExtractor` -> independent `BatchValidator` verification of Halo 2 + RedPallas SpendAuth + `bindingSig`) over the Go HTTP relayer (`POST /api/v1/pczt/sponsor` & `POST /api/v1/pczt/submit`).
- **7-role [ZIP 374](https://zips.z.cash/zip-0374) PCZT state machine** (`Creator` through `Extractor`) with post-`IOFinalized` structural immutability.
- **Overflow-safe multi-asset balance enforcement** and [ZIP 317](https://zips.z.cash/zip-0317) fee calculation (`128-bit` ceiling quote pricing).
- **Concurrency-safe ZEC note pool** with best-fit selection, random `leaseID` tokens, deterministic TTL expiry, and atomic `CommitSpend`.
- **Two-way anti-fraud:** Server-side structural snapshot validation against client tampering (`400 tampered_pczt` + immediate lease release) and client-side `verifySponsoredPCZT` rejecting 8/8 Rogue Relayer substitution attacks before signing.
- **Two runnable end-to-end demos:** `make demo` (5-second pure-Go gasless ZSA `USDC` flow + tamper demo) and `make demo-real-pczt` (real `librustzcash` Orchard v5 PCZT + Halo 2 + RedPallas + `bindingSig` + tamper rejection over HTTP).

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

- **Pure Go Mode (`make demo`, `make test`):** Linux or macOS with `Go 1.22+`, `make`, and `curl`. `0` third-party Go modules (`go.mod` uses the Go standard library only).
- **Real `librustzcash` PCZT Mode (`make demo-real-pczt`, `make test-all`):** Requires `rustc` and `cargo` (compiles `rust-pczt-bridge/` in `--release` with `pczt 0.11.0`, `orchard 0.17.0`, and `zcash_primitives 0.32.1`; no CGo).
- **No external credentials or RPCs required:** `cmd/relayer` generates an ephemeral keypair and in-memory ZEC note pool at startup.

### Commands

```bash
# 1. Pure-Go gasless ZSA demo (~5 seconds):
# Builds bin/relayer & bin/client, runs gasless 100 USDC transfer (0 ZEC client)
# + live tamper rejection over HTTP, and shuts down cleanly via SIGTERM.
make demo

# 2. Real librustzcash PCZT + Halo 2 demo (Orchard v5):
# Builds Go binaries + rust-pczt-bridge (--release), starts relayer with --rust-bridge,
# runs 2-party Orchard PCZT + Halo 2 proving + RedPallas SpendAuth/bindingSig
# + independent BatchValidator verification + tamper rejection over HTTP.
make demo-real-pczt
```

Other Makefile targets:

```bash
make build          # Compile bin/relayer and bin/client
make build-rust     # Compile rust-pczt-bridge in --release mode
make vet            # Run go vet ./...
make test           # Run go test -race -count=1 ./... (skips Rust tests if binary absent)
make test-all       # Run Go race tests + Rust --release tests
make run-relayer    # Run relayer on :8080 (override via RELAYER_ADDR)
make clean          # Remove bin/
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
| `--rust-bridge` | `RELAYER_RUST_BRIDGE` | `""` | Optional path to `rust-pczt-bridge` binary enabling `/api/v1/pczt/*` |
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
| `--mode` | `full-demo` | Execution mode: `transfer`, `tamper-demo`, `full-demo`, or `real-pczt` |
| `--rust-bridge` | `./rust-pczt-bridge/target/release/rust-pczt-bridge` | Path to `rust-pczt-bridge` binary (used with `--mode real-pczt`) |
| `--timeout` | `10s` | HTTP request timeout |

```bash
./bin/client --relayer http://127.0.0.1:8080 --mode transfer
./bin/client --relayer http://127.0.0.1:8080 --mode tamper-demo
./bin/client --relayer http://127.0.0.1:8080 --mode full-demo
./bin/client --relayer http://127.0.0.1:8080 --mode real-pczt --timeout 60s
```

---

## 4. Zcash Integration & Privacy Boundary

- **Network Used:** **Local simulation.** ZSA v6 ([ZIP 226](https://zips.z.cash/zip-0226) / [ZIP 227](https://zips.z.cash/zip-0227)) is not yet active on public Zcash testnet or mainnet.
- **Protocols Used:** [ZIP 374](https://zips.z.cash/zip-0374) (PCZT role lifecycle), [ZIP 226](https://zips.z.cash/zip-0226) / [ZIP 227](https://zips.z.cash/zip-0227) (multi-asset shielded transfers), [ZIP 317](https://zips.z.cash/zip-0317) (proportional fee calculation).

### Separation of Guarantees

- **Zcash Protocol Design:** Defines multi-party PCZT role separation, per-asset zero-sum shielded balances, ZIP 317 fee rules, single-use nullifiers, and atomic transaction sighash binding.
- **Application (`zcash-paymaster`):** Enforces the 7-state PCZT machine, overflow-safe balance and fee validation, canonical binary sighash computation, client-signs-first ordering, server-side `StructuralEqual` checks, client-side `verifySponsoredPCZT`, TTL lease isolation, bounded memory rings, and `[]byte` cryptographic boundary isolation.
- **Relayer Operator Assumptions:** Availability/liveness (relayer can refuse to sponsor or drop `/submit`, but cannot steal ZSA funds), ZSA/ZEC exchange-rate pricing, ZEC note pool liquidity, and non-logging of client IP metadata.
- **Real vs Locally Simulated Components:**
  - **Real `librustzcash` Cryptography (`rust-pczt-bridge/`):** Real v5 Orchard `pczt` construction, Halo 2 zk-SNARK proving/verifying, ZIP 244 sighashes, RedPallas SpendAuth + `bindingSig`, and consensus Zcash v5 transaction extraction verified independently via `orchard::bundle::BatchValidator`.
  - **Locally Simulated (ZSA v6):** Multi-asset ZSA execution (`internal/mempool.Simulator`), in-memory ZEC note inventory (`internal/notepool`), and `MockEd25519Engine` standing in for ZSA v6 proving behind `pczt.CryptoEngine` (because ZIP 226/227 ZSA is not yet live on public testnet/mainnet).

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

# End-to-end live HTTP demonstrations
make demo            # Pure Go gasless ZSA v6 transfer + tamper demo
make demo-real-pczt  # Real librustzcash Orchard v5 PCZT + Halo 2 + RedPallas + tamper demo

# Combined Go (-race) + Rust (--release) test suite
make test-all
```

### Expected Results (Observed)

- `make vet`: Exits `0` with zero warnings.
- `make test`: `499` race-free Go tests pass across all 7 packages (including live HTTP and IPC `rust-pczt-bridge` integration tests when the release binary is built).
- `cd rust-pczt-bridge && cargo test --release`: `4/4` tests pass in `~2.3s` (full 2-party Orchard PCZT + Halo 2 + RedPallas + `bindingSig` + independent `BatchValidator`, post-`IoFinalized` tamper rejection, raw v5 `bindingSig` bit-flip rejection, Rogue Relayer rejection, unsigned client rejection, and fee underpayment rejection).
- Fuzzing: `~900k` executions across `FuzzPCZTJSONAndValidateStructure` and `FuzzSighashCanonicalDeterminism` with `0` panics and `0` determinism failures.
- Chaos E2E (`TestE2EChaosMixedTrafficAndZECConservation`): 48 concurrent goroutines running mixed honest, tampering, replay, griefing, and double-spend traffic confirm exact ZEC conservation (`1,200,000 == 550,000 + 650,000` zatoshi and `reserved_count == 0`).
- Rogue Relayer Defense (`TestClientDefendsAgainstRogueRelayer`): `8/8` rogue relayer attacks rejected client-side before `/submit` is called.
- Live Pure-Go Demo (`make demo`): Completes gasless `100 USDC` transfer (`0 ZEC` client spend, relayer pool balance drops by exact `25,000 zatoshi` ZIP 317 fee, change returned), then confirms tampered PCZT rejection (`HTTP 400 tampered_pczt`) with immediate ZEC lease restoration.
- Live `librustzcash` Demo (`make demo-real-pczt`): Co-constructs a 3-action Orchard v5 PCZT (`4,567 B` -> `6,879 B` -> `16,545 B`), generates a `9,536 B` Halo 2 proof, extracts a `12,321 B` consensus Zcash v5 transaction (`value_balance=15,000 zatoshi`), confirms `verified=true` via independent `BatchValidator`, and rejects both post-`IoFinalized` PCZT tampering (`HTTP 400 tampered_pczt` + immediate lease release) and a raw v5 `bindingSig` bit-flip (`raw_tx_verified=false`).

---

## 6. Cryptography Scope & Limitations

- **Real `librustzcash` Sidecar (`rust-pczt-bridge/`):** Uses official `pczt 0.11.0`, `orchard 0.17.0`, and `zcash_primitives 0.32.1` to execute real 2-party Orchard v5 PCZT construction, Halo 2 zk-SNARK proofs, ZIP 244 sighashes, RedPallas SpendAuth and `bindingSig` signatures, and consensus Zcash v5 serialization/verification over JSON `stdin`/`stdout` (zero CGo).
- **Pure-Go ZSA Engine (`MockEd25519Engine`):** Located in `pkg/pczt/engine.go`, implementing `pczt.CryptoEngine` over opaque `[]byte` slices for the multi-asset ZSA v6 flow. It uses real `crypto/ed25519` spend authorization signatures, domain-separated SHA-256 action proofs, length-prefixed canonical binary `ComputeSighash` (`ZCASH-PAYMASTER-SIGHASH-V1`), and an independently verifiable 96-byte Ed25519 `BindingSig`. Zero `crypto/ed25519` imports exist in `internal/*` or `cmd/*`.
- **Incomplete Features & Known Limitations:**
  - Local simulation only (no `zebrad`/`zcashd` or `lightwalletd` RPC integration; ZSA v6 is not yet live on public testnet/mainnet).
  - Plaintext recipient and transfer amount visibility to the relayer in MVP JSON until split-`rcv` additive `bindingSig` is implemented.
  - Plain HTTP transport without Tor Onion Service or Nym mixnet wrapping.
  - In-memory note pool, quote store, and mempool simulator (state resets on restart; production requires ACID persistence and public anti-Sybil rate limiting).

---

## 7. Existing Work & AI Disclosure

- **Prior Work:** None. All code, tests, and documentation were written during Zcash Build Weekend 2026.
- **Third-Party Code & Libraries:** The Go module (`go.mod`) has `0` external dependencies (Go 1.22+ standard library only). The optional isolated Rust sidecar (`rust-pczt-bridge/`) depends on official `librustzcash` crates (`pczt`, `orchard`, `zcash_primitives`, `zcash_protocol`, `zcash_transparent`, `zcash_note_encryption`, `incrementalmerkletree`, `pasta_curves`, `reddsa`) plus `serde`, `serde_json`, `hex`, and `rand`.
- **AI Assistance Disclosure:** AI coding tools assisted with implementation, code review, documentation drafting, and adversarial test authoring, and the demo video voiceover uses synthetic TTS (`en-US-AndrewMultilingualNeural` via `edge-tts`). All protocol design, invariants, and code paths were reviewed and verified by the author via `go vet`, `go test -race`, `cargo test --release`, Go fuzzing, and live `make demo` / `make demo-real-pczt` execution.

---

## 8. Submitted Version & Demo

- **Repository URL:** `https://github.com/Isarotety/zcash-paymaster`
- **Submitted Version:** Identified by the exact 40-character commit hash (`git rev-parse HEAD`) submitted via `https://buildz.cash/submit`.
- **Demo Video:** Recorded in [assets/hackathon_demo.mp4](assets/hackathon_demo.mp4) (`<= 3` minutes) and posted to `https://t.me/zcashkz/595` (exact Telegram message link provided in the submission form).
- **Application URL:** Not applicable — `zcash-paymaster` is a local developer infrastructure prototype (HTTP relayer daemon + CLI wallet) rather than a hosted web application.
