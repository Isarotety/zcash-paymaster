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

- **Pure Go core, zero external Go dependencies:** Go 1.22+ standard library only across 7 packages (`pkg/pczt`, `internal/notepool`, `internal/mempool`, `internal/relayer`, `internal/rustbridge`, `cmd/relayer`, `cmd/client`).
- **Real `librustzcash` PCZT + Halo 2 sidecar (`rust-pczt-bridge/`):** Isolated Rust binary (`pczt 0.11.0`, `orchard 0.17.0`, `zcash_primitives 0.32.1`, JSON `stdin`/`stdout`, zero CGo) wired to `POST /api/v1/pczt/sponsor` and `POST /api/v1/pczt/submit`. Executes real 2-party Orchard v5 PCZT construction, Halo 2 zk-SNARK proving, RedPallas SpendAuth (user first, relayer second) and `bindingSig`, consensus Zcash v5 transaction extraction (`12,321 B`), independent `BatchValidator` verification (`verified=true`), and post-`IoFinalized` / v5 bit-flip tamper rejection.
- **Cryptographic boundary isolation (`pczt.CryptoEngine`):** Zero `crypto/ed25519` imports outside `pkg/pczt`; all keys, proofs, signatures, and sighashes cross as opaque `[]byte`.
- **Two-way anti-fraud & bounded state:** Tampered client submissions fail with `HTTP 400 tampered_pczt` and immediately release the ZEC lease; client `verifySponsoredPCZT` rejects 8/8 Rogue Relayer attacks before signing; stale/waking clients receive `HTTP 410 session_expired` without disturbing re-leased notes; quotes and sessions evict into O(1) bounded rings (`429 too_many_quotes` at cap).
- **Verification:** `499` race-free Go tests (`go test -race -count=1 ./...`), `4` Rust `--release` tests (`cargo test --release`), `~900k` Go fuzz executions (`0` panics), and a 48-goroutine E2E chaos test proving exact ZEC conservation (`1,200,000 == 550,000 + 650,000` zatoshi, `reserved_count == 0`).

### How to Run

```bash
git clone https://github.com/Isarotety/zcash-paymaster
cd zcash-paymaster
make demo            # Pure-Go gasless ZSA demo (~5s)
make demo-real-pczt  # Real librustzcash Orchard v5 PCZT + Halo 2 demo
make vet && make test-all
```

### AI Disclosure & Scope Honesty

- Built during Zcash Build Weekend 2026 with zero third-party Go modules (`go.mod` stdlib-only) plus an isolated `rust-pczt-bridge` crate using official `librustzcash` crates (`pczt`, `orchard`, `zcash_primitives`).
- Real `librustzcash` Halo 2 + RedPallas + `bindingSig` proving and consensus v5 extraction run via `make demo-real-pczt` on local Orchard fixtures. Because ZSA v6 (ZIP 226/227) is not yet live on public Zcash testnet/mainnet, multi-asset ZSA execution (`make demo`) uses `MockEd25519Engine` and `internal/mempool.Simulator`.
- AI coding tools assisted with implementation, review, documentation, and adversarial test authoring, and the demo video narration uses synthetic TTS voiceover (`en-US-AndrewMultilingualNeural` via `edge-tts`). All protocol logic and invariants were verified by the author via `go vet`, `go test -race`, `cargo test --release`, fuzzing, and live `make demo` / `make demo-real-pczt`.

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
- Pure Go 1.22+ (0 external Go dependencies) across 7 packages + isolated librustzcash Rust sidecar (pczt 0.11.0, orchard 0.17.0, zero CGo)
- 499 race-free Go tests (go test -race -count=1 ./...) + 4 Rust --release tests (Halo 2 + RedPallas + bindingSig + BatchValidator)
- ~900k Go fuzz runs (0 panics)
- 48-goroutine E2E chaos test: exact ZEC conservation (1,200,000 == 550,000 + 650,000, reserved_count == 0)
- Two-way anti-fraud: 8/8 Rogue Relayer attacks rejected client-side; tampered PCZTs rejected with HTTP 400 tampered_pczt and immediate ZEC lease release; raw v5 bindingSig bit-flip rejected (verified=false)

Reproduce locally:
  make demo
  make demo-real-pczt
  make vet && make test-all

Scope & disclosure: Real librustzcash Orchard v5 PCZT + Halo 2 + RedPallas + bindingSig verification runs via make demo-real-pczt on local fixtures. Because ZSA v6 is not yet live on public Zcash testnet/mainnet, multi-asset ZSA execution (make demo) uses a local zero-trust mempool simulator and MockEd25519Engine isolated behind pczt.CryptoEngine ([]byte). AI coding tools assisted with implementation, review, and test authoring, and the demo video narration uses synthetic TTS (en-US-AndrewMultilingualNeural); all logic was verified by the author via go vet, -race, cargo test --release, fuzzing, and live demos.

Repo: https://github.com/Isarotety/zcash-paymaster
Commit: <COMMIT_HASH>
```
