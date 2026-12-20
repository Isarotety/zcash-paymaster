# Hackathon Submission — zcash-paymaster

## Project Name
Zcash Private Paymaster (Gasless ZSA)

## Tagline (92 chars)
Protocol-level gasless ZSA transfers on Zcash via ZIP 374 (PCZT) — no smart contracts or CEX.

## Problem
Zcash Shielded Assets (ZIP 226/227) allow private tokens such as shielded USDC natively on Zcash, while ZIP 317 requires network fees in native ZEC. A user holding `100 USDC` and `0 ZEC` cannot send a transaction without acquiring a fraction of a cent in ZEC — forcing a detour through a KYC centralized exchange that breaks UX and leaks privacy.

## Solution
`zcash-paymaster` implements gasless ZSA transfers at the transaction-construction layer using ZIP 374 (PCZT), with no smart contracts and no consensus changes beyond ZSA and PCZT:

1. Client (`0 ZEC`, `100 USDC`) requests a one-time ZIP 317 quote (`GET /api/v1/quote?asset=USDC&actions=3`) and builds a `PCZT` spending `100 USDC` -> `99.85 USDC` to the recipient and `0.15 USDC` to the relayer.
2. Relayer (`POST /api/v1/sponsor`) checks ZSA balance (`0`) and fee output, reserves a shielded ZEC note from `notepool` with a TTL `leaseID`, appends its ZEC spend and ZEC change output, runs `IOFinalizer` to freeze structure and compute canonical `sighash`, and stores a session snapshot.
3. Client runs `verifySponsoredPCZT` (verifying its original ZSA actions byte-for-byte and confirming relayer additions are native ZEC only), then executes `Prover` + `Signer` first.
4. Relayer (`POST /api/v1/submit`) verifies `StructuralEqual`, recomputes `sighash`, validates all client proofs and signatures, co-signs its ZEC spend, builds `BindingSig`, extracts `FinalTransaction`, submits to an independent zero-trust `mempool`, and commits the spent ZEC note + change output only after mempool acceptance.

## Technical Architecture & Security Highlights
- **Pure Go, zero external dependencies:** Go 1.22+ stdlib across 6 packages (`pkg/pczt`, `internal/notepool`, `internal/mempool`, `internal/relayer`, `cmd/relayer`, `cmd/client`).
- **Cryptographic isolation (`pczt.CryptoEngine`):** Zero `crypto/ed25519` imports outside `pkg/pczt`; all keys, proofs, and signatures pass as `[]byte`. `MockEd25519Engine` (real Ed25519, length-prefixed canonical binary `sighash`, 96-byte verifiable `BindingSig`) is designed as a single-adapter swap for the Rust `pczt` crate (`librustzcash`) via CGo/FFI.
- **Two-way anti-fraud & anti-griefing:** Tampered client submissions fail with `400 tampered_pczt` and immediately release the ZEC lease; client `verifySponsoredPCZT` blocks Rogue Relayer output substitution before signing; stale/waking clients receive `410` without disturbing re-leased notes; quotes and sessions evict into O(1) bounded rings.
- **Verification:** `495` race-free tests (`go test -race -count=1 ./...`), `~900k` Go fuzz runs (`0` panics), and a 48-goroutine E2E chaos test proving exact ZEC conservation (`initial_pool_balance == final_available_balance + sum(mempool_fees)` and `reserved_count == 0`).

## How to Run
```bash
git clone <your-repo-url>
cd zcash-paymaster
make demo
make vet && make test
```

## Tags
`Zcash`, `ZIP-374`, `PCZT`, `ZSA`, `ZIP-317`, `Paymaster`, `Go`, `Privacy`
