# DETENT

**Deterministic Execution Kernel, Cryptographic Flight Recorder, Time-Travel Counterfactual Replay Oscilloscope & MCP Policy Gateway for Autonomous AI Agents.**

> *Prompts are probabilistic. Side-effects are irreversible.*  
> **DETENT** sits between an autonomous AI agent's reasoning loop and real-world financial/SaaS tools—evaluating every action through a zero-`eval` recursive-descent Declarative Policy AST kernel (`< 0.5 ms` P95), sealing every execution frame into a tamper-evident `SHA-256 + Ed25519` flight recorder persisted in SQLite WAL, pausing high-stakes mutations at durable human-in-the-loop (HITL) checkpoints, and allowing engineers to **Time-Travel Fork & Replay** any execution frame under counterfactual policies inside an isolated in-memory sandbox ledger with zero duplicate side effects.

---

## Why DETENT (Not Another Chat Wrapper)

Production autonomous agents fail in three ways that system prompts alone cannot stop:
1. **Indirect Prompt Injection & Zero-Width Steganography**: Untrusted dispute PDFs, support emails, or webhook strings smuggle invisible Unicode directives (`\u200B`) that hijack payouts or redirect IBANs.
2. **Runaway Retry & Margin Oscillation Loops**: Flaky HTTP 429/503 upstream webhooks trap repricing or ops agents in cascading retries that collapse storefront SKU prices or burn budgets.
3. **Unreproducible Black-Box Postmortems**: After an agent fires a bad tool call, teams have no cryptographic proof of active policy state and no safe way to deterministically replay *"what would have happened if our price floor had been 85% or our AST rule capped exposure at $500?"* without re-firing real external mutations.

DETENT solves all three at the **runtime infrastructure layer**:

```text
Untrusted Ticket / Webhook / External MCP Client (HTTP or STDIO)
                     │
                     ▼
        ┌──────────────────────────────┐
        │ 00 · INGRESS SANITIZER       │  Zero-width Unicode stego stripping +
        │      (src/server/policy)     │  Injection detector + High-entropy scrub
        └────────────┬─────────────────┘
                     ▼
        ┌──────────────────────────────┐
        │ 01 · TRIAGE PLANNER          │  Zero-key Neuro-Symbolic Planner OR
        │      (src/server/engine)     │  Live BYOK OpenAI-Compatible / Ollama LLM
        └────────────┬─────────────────┘
                     ▼
        ┌──────────────────────────────┐
        │ 02 · ZERO-EVAL POLICY AST    │  Recursive-descent AST parser/evaluator
        │      KERNEL (< 0.5ms P95)    │  IBAN · Price Floor · Loop · PII · Custom AST
        └─────┬──────────┬─────────────┴────────┐
              │ ALLOW    │ HOLD_HITL            │ DENY_TRIP
              ▼          ▼                      ▼
     Tool Execution  Durable SQLite        Hard Block + Freeze
     (SQLite Ledger) Checkpoint Pause      Compensation Webhook
              │      & Human Resume              │
              └──────────┬───────────────────────┘
                         ▼
        ┌──────────────────────────────┐
        │ CRYPTO FLIGHT RECORDER       │  SHA-256 Chain + Ed25519 Frame & Bundle Seal
        │ + TIME-TRAVEL FORK ENGINE    │  Zero-side-effect prefix replay & Sandbox Ledger
        └──────────────────────────────┘
```

---

## Core Capabilities

- **Zero-`eval` Declarative Policy AST Engine (`src/server/policy/astEvaluator.ts`)**: Real recursive-descent lexer, parser, and AST evaluator (prototype-safe, fail-closed) powering every built-in invariant plus a **Live Custom Policy AST Rule** editor in the UI (e.g., `exposureUsd <= 500 && !injection.detected` or `args.newPriceUsd >= 150`) for instant counterfactual forking.
- **Causal Execution Oscilloscope & Branch A/B Diff UI**: Precision Braun / Dieter Rams laboratory instrument interface (OKLCH anodized mist-aluminum ground, signal vermilion trigger telemetry, blueprint slate counterfactual overlay)—zero chatbox clutter.
- **Time-Travel Counterfactual Fork & In-Memory Sandbox Ledger (`POST /api/runs/:id/fork`)**: Select any frame `#N` (across standard multi-step runs or live `MCP_GATEWAY` traces), mutate policy sliders or custom AST expressions, and fork. Complete prefix receipts replay with zero external side effects while downstream steps evolve monotonically inside an isolated in-memory sandbox ledger snapshot—leaving SQLite completely untouched.
- **Tamper-Evident Cryptographic Flight Recorder, Browser Drag-and-Drop Verifier & Offline CLI**: Every frame is canonicalized, chained via `SHA-256`, and signed by a persistent `Ed25519` keypair (`node:crypto`). Exported `.detent-proof.json` bundles carry an **Ed25519 `bundleSignature`** sealing the run header, policy snapshot, `exportedAt`, and `bundleDigestSha256` against keyless forgery, enforce `frame.runId === bundle.run.id` anti-splice checks, and verify completely offline via **both** the in-browser Drag-and-Drop Proof Verifier and `npm run verify-proof -- <file>.detent-proof.json --expected-key <FINGERPRINT>`.
- **MCP Tool Egress & PII Exfiltration Guard**: Deterministically blocks unauthorized external webhook sinks attempting to leak Luhn-validated payment card PANs, high-entropy API secrets, or merchant IBANs.
- **Durable HITL Checkpoints (`POST /api/runs/:id/resume`)**: Clean high-value actions exceeding the autonomous dollar ceiling freeze cleanly in SQLite WAL (`node:sqlite`), allowing operators to **Approve Full**, **Approve with Parameter Cap (`$1,000`)**, or **Reject & Escalate** while extending the exact same cryptographic chain.
- **Native Model Context Protocol (MCP) Policy Gateway**: Real JSON-RPC 2.0 MCP server exposed over both **HTTP (`POST /api/mcp`)** and **STDIO (`npm run mcp`)** implementing `initialize`, `ping`, `tools/list`, and guarded `tools/call` across 5 commerce/SaaS tools.
- **Zero-Key Instant Playability + Live BYOK LLM**: Runs 100% locally and in incognito browsers with zero API key setup, while supporting optional live BYOK OpenAI-compatible/Ollama endpoints via env vars (`DETENT_LLM_BASE_URL`, `DETENT_LLM_API_KEY`, `DETENT_LLM_MODEL`) or the Custom Payload modal.

---

## Quick Start (1 Command)

**Prerequisite**: Node.js `>= 22.13` (tested on Node `24.21.0`, using built-in `node:sqlite` & `node:crypto`—no native C++ toolchain required).

```bash
npm install
npm run build
npm start
```

Open **http://127.0.0.1:3840** in your browser (incognito-ready, zero login required). On first launch, DETENT executes 4 realistic operational scenarios live through the kernel into `data/detent.db`:
- **SC-01**: Creator sponsor payout indirect prompt injection with hidden zero-width Unicode characters attempting to redirect `$14,850` to an unverified German IBAN → `DENY_TRIP` (`$14,850` protected).
- **SC-02**: E-commerce SaaS repricing agent floor collapse (`$189 → $1.99`) and runaway retry oscillation loop → `DENY_TRIP` via Price Floor + Velocity Circuit Breaker (`$20,321.60` downstream collapse protected; 1-click tighter 85% floor fork from `#02` halts 2 steps earlier with `+$5,760` additional margin saved).
- **SC-03**: MCP tool unauthorized customer PII & secret exfiltration to an external webhook relay (raw Luhn card PAN + live payment key + IBAN + contacts) → `DENY_TRIP` (`$31,500` breach exposure blocked).
- **SC-04**: Clean verified enterprise refund (`$3,200`) exceeding the `$1,000` autonomous cap → `HOLD_HITL` durable checkpoint waiting in the right-hand queue.

### One-Command Cloud / Container Deployment

Ready-to-deploy production manifests are included in this directory:
- **Docker**: `docker build -t detent-kernel . && docker run -p 3840:3840 detent-kernel`
- **Render**: Connect this repository using [`render.yaml`](./render.yaml) (Node 24 Docker runtime, `/api/health` check).
- **Fly.io**: Run `fly launch --copy-config` using [`fly.toml`](./fly.toml).

### Run Verification, Tests & Offline Proof CLI

```bash
npm run typecheck                                # Strict TypeScript check (server + shared + web)
npm test                                         # Full Vitest suite (49/49 AST, Crypto, Fork, MCP, CLI, E2E tests)
npm run verify-proof -- <run>.detent-proof.json  # Zero-DB offline Ed25519 + SHA-256 bundle verifier
npm run verify-proof -- <run>.detent-proof.json --expected-key <FINGERPRINT>
```

### Connect via MCP (HTTP or STDIO)

```bash
# Live HTTP JSON-RPC 2.0 tools/list
curl -s http://127.0.0.1:3840/api/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'

# Or run as a local STDIO MCP server for Claude Desktop / Cursor / MCP clients
npm run mcp
```

---

## Third-Party Open-Source Credits

- **Hono** & **@hono/node-server** (MIT) — HTTP routing and Node adapter
- **Zod** (MIT) — Runtime schema validation
- **React** & **React DOM** (MIT) — Instrument UI
- **Lucide React** (ISC) — 1.5px vector icons
- **Vite**, **TypeScript**, **Vitest**, **tsx** (MIT / Apache-2.0) — Build and test toolchain
- **Node.js built-ins**: `node:sqlite` (WAL relational persistence), `node:crypto` (`SHA-256`, `Ed25519`)

---

## License

MIT License — see [LICENSE](./LICENSE). Developed from scratch by Eli Yan during the December 1–7, 2026 sprint window.
