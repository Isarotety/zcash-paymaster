# zcash-paymaster

Protocol-level Private Paymaster for gasless Zcash Shielded Asset (ZSA) transfers via ZIP 374 (PCZT), ZIP 226/227, and ZIP 317. A user holding only private ZSA (`0 ZEC`) and a relayer co-construct one atomic shielded transaction where the user pays the relayer in ZSA and the relayer supplies native ZEC for the network fee — no smart contracts, no CEX onboarding.

- Go 1.22+, standard library only (`0` external dependencies)
- `495` race-free tests (`go test -race -count=1 ./...`), `~900k` fuzz executions (`0` panics)
- 7-role ZIP 374 PCZT state machine, ZIP 317 fee calculation, client-side Rogue Relayer verification

![Gasless ZSA Paymaster Demo](assets/demo.gif)

## Quick Start

Requires Go 1.22+, `make`, and `curl`.

```bash
# Build binaries, start relayer on 127.0.0.1:18080, run gasless USDC transfer
# + adversarial tamper demo, and shut down via SIGTERM.
make demo
```

```bash
make test         # go test -race -count=1 ./...
make vet          # go vet ./...
make build        # build bin/relayer and bin/client
make run-relayer  # go run ./cmd/relayer --addr :8080 (override via RELAYER_ADDR)
make clean        # remove bin/
```

### CLI Options

Relayer (`cmd/relayer/main.go`, flags override `RELAYER_*` environment variables):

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

Environment variables: `RELAYER_ADDR`, `RELAYER_NOTE_COUNT`, `RELAYER_NOTE_AMOUNT`, `RELAYER_QUOTE_TTL`, `RELAYER_LEASE_TTL`, `RELAYER_RATE_NUM`, `RELAYER_RATE_DEN`, `RELAYER_ADDRESS`, `RELAYER_LOG_LEVEL`.

Client (`cmd/client/main.go`, modes: `transfer`, `tamper-demo`, `full-demo`):

```bash
./bin/client --relayer http://127.0.0.1:8080 --asset USDC --amount 100000000 \
  --recipient zs1recipient000000000000000000000000000000 --mode transfer --timeout 10s

./bin/client --relayer http://127.0.0.1:8080 --mode tamper-demo
./bin/client --relayer http://127.0.0.1:8080 --mode full-demo
```

## Protocol Flow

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

Full package layout, role transitions, and HTTP error codes are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Verified Invariants

| # | Invariant | Implementation & Verification |
|---|---|---|
| 1 | Sighash atomicity & anti-fraud | Canonical binary `ComputeSighash` with domain tag (`ZCASH-PAYMASTER-SIGHASH-V1`) and `uint32` length-prefixing (no `json.Marshal`). Any 1-bit change in any `Spend`, `Output`, `Fee`, or `ExpiryHeight` fails `VerifyProof`, `VerifySignature`, and `VerifyBindingSig`. Client `verifySponsoredPCZT` rejects 8/8 Rogue Relayer substitution cases before signing. |
| 2 | Signature ordering (anti-griefing) | Client always proves and signs first (`StatePartiallySigned`). Relayer verifies all client spend proofs and signatures before signing its ZEC spend or broadcasting; invalid or unsigned requests fail with `400` and release the ZEC lease. |
| 3 | Note pool & bounded memory | `notepool.Pool` uses best-fit selection, `leaseID` tokens, and injectable clocks (`WithClock`, zero `time.Sleep` in tests). Expired leases auto-release and return `ErrLeaseExpired` (`410`) to stale callers without affecting re-leased notes. Quotes and sessions evict into O(1) bounded rings (`429 too_many_quotes` at cap). 48-goroutine E2E chaos test confirms exact ZEC conservation: `1,200,000 == 550,000 + 650,000` and `reserved_count == 0`. |
| 4 | Multi-asset balance & ZIP 317 | Overflow-safe `math/bits.Add64`/`Sub64`/`Mul64` (`ErrAmountOverflow`) enforces `sum(Spends) == sum(Outputs)` for every `AssetID != ZEC` and `sum(ZEC Spends) - sum(ZEC Outputs) == fee >= CalculateZIP317Fee(actions)`. Quotes price worst-case `clientActions + 2` via 128-bit ceiling math; `mempool.Simulator` re-validates every transaction and blocks double-spent nullifiers (`409 double_spend`). |
| 5 | Cryptographic boundary isolation | Zero `crypto/ed25519` imports in `internal/*` or `cmd/*`. All keys, signatures, proofs, and hashes cross `pczt.CryptoEngine` as `[]byte`. Private keys are never logged in `log/slog`; HTTP handlers return static error messages with zero raw `err.Error()` leaks. |
| 6 | Engineering hygiene | Zero third-party modules in `go.mod`, clean `go vet ./...`, `495` tests passing under `go test -race -count=1 ./...` (`76.9%–97.1%` coverage across all 6 packages), and `~900k` Go fuzz executions with `0` panics. |

## Cryptography Scope

This prototype implements `pczt.CryptoEngine` via `MockEd25519Engine` (`pkg/pczt/engine.go`): real `crypto/ed25519` spend authorization signatures, domain-separated SHA-256 proofs, length-prefixed canonical binary `ComputeSighash`, and an independently verifiable 96-byte Ed25519 `BindingSig` committing to sighash, sorted asset balances, and witnesses. No verification method is stubbed.

Moving to Zcash testnet/mainnet upon ZSA (v6) activation requires:

1. **`librustzcash` (`pczt` crate) adapter via CGo/FFI:** Replace `MockEd25519Engine` behind `pczt.CryptoEngine` (`[]byte` boundary) with Halo 2 / Orchard + ZSA (ZIP 226/227), ZIP 244 sighash, and RedPallas signatures without changing `internal/relayer`, `internal/notepool`, `internal/mempool`, or `cmd/*`.
2. **Additive / threshold `bindingSig`:** Split value-commitment randomness (`rcv = rcv_client + rcv_relayer`) so the relayer verifies its own ZSA fee output via its incoming viewing key without observing the client's recipient amount.
3. **Network privacy & persistence:** Route client HTTP traffic over Tor Onion Services or Nym mixnet, back `notepool` with persistent storage, and wire transaction broadcast to `zebrad`/`zcashd` + `lightwalletd`.

## License

MIT — see [LICENSE](LICENSE).
