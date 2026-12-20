# Hackathon Submission Copy — Zcash Private Paymaster

## Project Name
**Zcash Private Paymaster (Gasless ZSA)**

## Tagline (95 chars)
Protocol-level gasless ZSA transfers on Zcash via ZIP 374 (PCZT) — no smart contracts, no CEX.

---

## Problem
With Zcash Shielded Assets (**ZIP 226 / ZIP 227**), users can hold private tokens such as shielded `USDC` natively on Zcash. However, **ZIP 317** requires every transaction to pay network fees in native `ZEC`. A new user who receives private `USDC` with `0 ZEC` faces a privacy-breaking UX wall: they cannot move their funds without first buying native `ZEC` on a centralized exchange (typically requiring KYC) or begging a faucet.

## Solution
**Zcash Private Paymaster** solves gasless ZSA transfers purely at the transaction-construction layer using **ZIP 374 (Partially Constructed Zcash Transactions — PCZT)** — requiring **zero smart contracts** and **zero consensus changes** beyond ZSA and PCZT.

1. The **Client** (`0 ZEC`, `100 USDC`) requests a one-time ZIP 317 quote (`GET /api/v1/quote?asset=USDC&actions=3`) and builds a `PCZT` spending `100 USDC` → `99.85 USDC` to the recipient + `0.15 USDC` fee to the relayer.
2. The **Relayer** (`POST /api/v1/sponsor`) validates the ZSA balance (`0`) and fee output, reserves a shielded `ZEC` note from its concurrency-safe `notepool` with a TTL lease token, injects its `ZEC` spend + `ZEC` change output, and executes the `IOFinalizer` role to freeze all inputs/outputs and compute a single canonical `sighash`.
3. The **Client** defends against a **Rogue Relayer** (`verifySponsoredPCZT`) by checking that every original ZSA action was preserved byte-for-byte and only native `ZEC` actions were added, then executes `Prover` + `Signer` **first** (Anti-Griefing).
4. The **Relayer** (`POST /api/v1/submit`) verifies `StructuralEqual` against its saved snapshot, independently recomputes `sighash`, verifies every client proof and signature, co-signs its `ZEC` spend, constructs the `BindingSig` (`Combiner`), extracts the `FinalTransaction` (`Extractor`), broadcasts to an independent zero-trust `mempool`, and atomically commits the spent `ZEC` note while returning the `ZEC` change note to the pool.

---

## Technical Architecture & Security Highlights
- **Zero External Dependencies (Go 1.22+ stdlib only):** Clean, auditable codebase across 6 packages (`pkg/pczt`, `internal/notepool`, `internal/mempool`, `internal/relayer`, `cmd/relayer`, `cmd/client`).
- **Strict ZIP 374 State Machine & Cryptographic Isolation:** All 7 ZIP 374 roles enforced with immutable post-`IOFinalized` IO. Cryptography is fully isolated behind `pczt.CryptoEngine` using opaque `[]byte` boundaries (zero `crypto/ed25519` imports outside `pkg/pczt`), making the MVP's `MockEd25519Engine` (real Ed25519, domain-separated length-prefixed canonical binary `sighash`, independently verifiable 96-byte `BindingSig`) a drop-in swap for the Rust `pczt` crate (`librustzcash`) via CGo/FFI upon Zcash v6 ZSA activation.
- **Battle-Tested Against Adversarial Attacks:**
  - **Two-Way Anti-Fraud:** Post-sponsor client tampering is caught (`400 tampered_pczt`) with instant lease release; rogue relayer output hijacking is blocked client-side before signing (`verifySponsoredPCZT`).
  - **Anti-Griefing & Lease Safety:** Client always signs first; abandoned `/sponsor` sessions auto-release on TTL expiry; `leaseID` tokens stop waking clients (`410`) from disrupting re-leased notes; O(1) bounded ring buffers prevent quote/session memory leaks (`429 too_many_quotes`).
  - **Zero-Trust Mempool & Overflow-Safe Math:** Independent re-verification of `TxID`, `Sighash`, ZIP 317 fees, `math/bits.Add64` multi-asset balances, proofs, signatures, `BindingSig`, and global nullifier double-spend tracking (`409 double_spend`).
- **Verified Quality:** `495+` race-free tests (`go test -race -count=1 ./...`), `~900,000` Go fuzz executions (`0` panics), and a 48-goroutine E2E Chaos Audit proving exact ZEC conservation (`initial_pool_balance == final_available_balance + sum(mempool_fees)` and `reserved_count == 0`).

---

## How to Run
```bash
git clone <your-repo-url>
cd zcash-paymaster

# Self-contained E2E demo (gasless USDC transfer + adversarial tamper defense):
make demo

# Full race-checked test suite & static analysis:
make vet && make test
```

## Recommended Tags
`Zcash`, `ZIP-374`, `PCZT`, `ZSA`, `ZIP-317`, `Paymaster`, `Go`, `Privacy`
