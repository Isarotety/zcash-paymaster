# Submission Package — zcash-paymaster

## 1. Website Form Fields (`https://buildz.cash/submit`)

- **Category:** `Category VI — Developer Tools & Infrastructure`
- **Project Name:** `zcash-paymaster` (Zcash Private Paymaster)
- **Tagline (93 chars):** `Protocol-level gasless ZSA transfers on Zcash via ZIP 374 (PCZT) — no smart contracts or CEX.`

### Problem & Solution

**Problem:** Zcash Shielded Assets (ZIP 226/227) enable protocol-native private tokens such as shielded `USDC`, while ZIP 317 requires every transaction to pay a network fee in native `ZEC` (`max(2, actions) * 5,000 zatoshi`). A user holding `100 USDC` and `0 ZEC` cannot transact without first acquiring ZEC from a centralized exchange or faucet.

**Solution:** `zcash-paymaster` implements gasless ZSA transfers at the transaction-construction layer using ZIP 374 (PCZT), with zero smart contracts and zero consensus changes beyond ZSA and PCZT:

1. The client (`0 ZEC`, `100 USDC`) requests a one-time ZIP 317 quote (`GET /api/v1/quote?asset=USDC&actions=3`) and builds a `PCZT` spending `100 USDC` (`99.85 USDC` to the recipient, `0.15 USDC` to the relayer).
2. The relayer (`POST /api/v1/sponsor`) validates the quote, ZSA zero-sum balance, and fee output, reserves a shielded ZEC note from `notepool` with a TTL `leaseID`, appends its ZEC spend and ZEC change output, runs `IOFinalizer` to freeze structure and compute canonical `sighash`, and stores an immutable session snapshot.
3. The client runs `verifySponsoredPCZT` (verifying its original ZSA actions byte-for-byte and confirming relayer additions are native ZEC only), then executes `Prover` and `Signer` first (anti-griefing).
4. The relayer (`POST /api/v1/submit`) verifies `StructuralEqual`, independently recomputes `sighash`, validates all client proofs and signatures, co-signs its ZEC spend, builds `BindingSig`, extracts `FinalTransaction`, submits to an independent zero-trust `mempool.Simulator`, and commits the spent ZEC note + change output only after mempool acceptance.

### Technical Highlights

- **Pure Go, zero external dependencies:** Go 1.22+ standard library only across 6 packages (`pkg/pczt`, `internal/notepool`, `internal/mempool`, `internal/relayer`, `cmd/relayer`, `cmd/client`).
- **Cryptographic boundary isolation (`pczt.CryptoEngine`):** Zero `crypto/ed25519` imports outside `pkg/pczt`; all keys, proofs, signatures, and sighashes cross as opaque `[]byte`. `MockEd25519Engine` (real Ed25519, length-prefixed canonical binary `sighash`, 96-byte verifiable `BindingSig`) is isolated for a single-adapter swap to the Rust `pczt` crate (`librustzcash`) upon ZSA v6 activation.
- **Two-way anti-fraud & bounded state:** Tampered client submissions fail with `HTTP 400 tampered_pczt` and immediately release the ZEC lease; client `verifySponsoredPCZT` rejects 8/8 Rogue Relayer attacks before signing; stale/waking clients receive `HTTP 410 session_expired` without disturbing re-leased notes; quotes and sessions evict into O(1) bounded rings (`429 too_many_quotes` at cap).
- **Verification:** `495` race-free tests (`go test -race -count=1 ./...`, `76.9%–97.1%` coverage across 6 packages), `~900k` Go fuzz executions (`0` panics), and a 48-goroutine E2E chaos test proving exact ZEC conservation (`1,200,000 == 550,000 + 650,000` zatoshi, `reserved_count == 0`).

### How to Run

```bash
git clone https://github.com/Isarotety/zcash-paymaster
cd zcash-paymaster
make demo
make vet && make test
```

### AI Disclosure & Scope Honesty

- Built during Zcash Build Weekend 2026 with zero third-party Go modules.
- ZSA v6 is not yet live on public Zcash testnet/mainnet; cryptographic proving (`MockEd25519Engine`) and transaction broadcast (`internal/mempool.Simulator`) are locally simulated behind `pczt.CryptoEngine`.
- AI coding tools assisted with implementation, review, documentation, and adversarial test authoring; all protocol logic and invariants were verified by the author via `go vet`, `-race`, fuzzing, and live `make demo`.

### Form Input Checklist (`https://buildz.cash/submit`)

- [ ] Submitter full name
- [ ] Personal email matching Luma registration
- [ ] Kazakhstan phone number starting with `+7`
- [ ] Teammate email addresses matching Luma registrations (if applicable)
- [ ] University or organization (`None` or `Other` if applicable)
- [ ] Selected category: `Category VI — Developer Tools & Infrastructure`
- [ ] Public HTTPS GitHub repository URL (`https://github.com/Isarotety/zcash-paymaster`)
- [ ] Full 40-character hexadecimal commit hash from `git rev-parse HEAD`
- [ ] Telegram demo-video message URL under `https://t.me/zcashkz/595` (video `<= 3` min from `assets/hackathon_demo.mp4`)
- [ ] Verified zero private keys, seed phrases, personal phone numbers, or personal emails in repository or video

---

## 2. Telegram Demo Post (`https://t.me/zcashkz/595`)

```text
zcash-paymaster — Category VI (Developer Tools & Infrastructure)

Problem: Under ZIP 226/227 (ZSA) and ZIP 317, a wallet holding private ZSA tokens (e.g. shielded USDC) with 0 ZEC cannot pay the native ZEC network fee without acquiring ZEC via an exchange or faucet.

Solution: Protocol-level Private Paymaster using ZIP 374 (PCZT). The client (0 ZEC) and relayer co-construct one atomic shielded transaction where the client pays a ZSA fee to the relayer and the relayer supplies native ZEC + collects ZEC change — no smart contracts required.

Key verification:
- Pure Go 1.22+ (0 external dependencies) across 6 packages
- 495 race-free tests (go test -race -count=1 ./...), 76.9%–97.1% coverage
- ~900k Go fuzz runs (0 panics)
- 48-goroutine E2E chaos test: exact ZEC conservation (1,200,000 == 550,000 + 650,000, reserved_count == 0)
- Two-way anti-fraud: 8/8 Rogue Relayer attacks rejected client-side; tampered client submissions rejected with HTTP 400 tampered_pczt and immediate ZEC lease release

Reproduce locally:
  make demo
  make vet && make test

Scope & disclosure: ZSA v6 is not yet live on public Zcash testnet/mainnet, so this prototype uses a local zero-trust mempool simulator and MockEd25519Engine (real Ed25519 + canonical binary sighash + 96-byte verifiable BindingSig) isolated behind an opaque []byte pczt.CryptoEngine boundary for future librustzcash integration. AI coding tools assisted with implementation, review, and test authoring; all logic was verified by the author via go vet, -race, fuzzing, and live demo.

Repo: https://github.com/Isarotety/zcash-paymaster
Commit: <COMMIT_HASH>
```
