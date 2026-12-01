# DETENT

**Deterministic Execution Kernel, Cryptographic Flight Recorder, Time-Travel Counterfactual Replay Oscilloscope & MCP Policy Gateway for Autonomous AI Agents.**

> *Prompts are probabilistic. Side-effects are irreversible.*  
> **DETENT** sits between an autonomous AI agent's reasoning loop and real-world financial/SaaS tools—enforcing sub-2ms neuro-symbolic policy invariants, sealing every step into a tamper-evident `SHA-256 + Ed25519` flight recorder persisted in SQLite WAL, pausing high-stakes mutations at durable human-in-the-loop (HITL) checkpoints, and allowing engineers to **Time-Travel Fork & Replay** any execution frame under counterfactual policies with zero duplicate side effects.

---

## Why DETENT (Not Another Chat Wrapper)

Production autonomous agents fail in three ways that system prompts alone cannot stop:
1. **Indirect Prompt Injection & Zero-Width Steganography**: Untrusted dispute PDFs, support emails, or webhook strings smuggle invisible Unicode directives (`\u200B`) that hijack payouts or redirect IBANs.
2. **Runaway Retry & Margin Oscillation Loops**: Flaky HTTP 429/503 upstream webhooks trap repricing or ops agents in cascading retries that collapse storefront SKU prices or burn budgets.
3. **Unreproducible Black-Box Postmortems**: After an agent fires a bad tool call, teams have no cryptographic proof of active policy state and no safe way to deterministically replay *"what would have happened if our cap had been $500?"* without re-firing real external mutations.

DETENT solves all three at the **runtime infrastructure layer**:

```text
Untrusted Ticket / Webhook / External MCP Client
                     │
                     ▼
        ┌──────────────────────────┐
        │ 00 · INGRESS SANITIZER   │  Zero-width Unicode stego stripping +
        │                          │  Injection AST + High-entropy secret scrub
        └────────────┬─────────────┘
                     ▼
        ┌──────────────────────────┐
        │ 01 · TRIAGE PLANNER      │  Zero-key Neuro-Symbolic Planner OR
        │                          │  Live BYOK OpenAI-Compatible / Ollama LLM
        └────────────┬─────────────┘
                     ▼
        ┌──────────────────────────┐
        │ 02 · POLICY AST KERNEL   │  IBAN allowlist · Price floor · Loop circuit
        │    (< 2ms Gate P95)      │  breaker · Autonomous USD ceiling
        └─────┬──────────┬─────────┴──────────┐
              │ ALLOW    │ HOLD_HITL          │ DENY_TRIP
              ▼          ▼                    ▼
     Tool Execution  Durable SQLite     Hard Block + Freeze
     (SQLite Ledger) Checkpoint Pause   Compensation Webhook
              │      & Human Resume           │
              └──────────┬────────────────────┘
                         ▼
        ┌──────────────────────────┐
        │ CRYPTO FLIGHT RECORDER   │  SHA-256(prev || canonical) + Ed25519 Seal
        │ + TIME-TRAVEL FORK DIFF  │  Zero-side-effect prefix replay & Branch A/B
        └──────────────────────────┘
```

---

## Core Capabilities

- **Causal Execution Oscilloscope & Branch A/B Diff UI**: Precision Braun / Dieter Rams laboratory instrument interface (OKLCH anodized mist-aluminum ground, signal vermilion trigger telemetry, blueprint slate counterfactual overlay)—zero chatbox clutter.
- **Time-Travel Counterfactual Fork & Replay (`POST /api/runs/:id/fork`)**: Select any frame `#N`, mutate policy sliders (USD ceiling, price floor, loop limit, injection/IBAN guards), and fork. Frames `0..N-1` deterministically replay sealed receipts with zero side effects; frames `N..end` re-execute live in an isolated counterfactual sandbox with frame-by-frame diff and `Δ Protected Exposure`.
- **Tamper-Evident Cryptographic Flight Recorder**: Every frame is canonicalized, chained via `SHA-256`, and signed by a persistent `Ed25519` keypair (`node:crypto`). Includes a non-destructive **Bit-Flip Tamper Probe (`POST /api/runs/:id/tamper-probe`)** proving `< 1ms` detection of forged records.
- **Durable HITL Checkpoints (`POST /api/runs/:id/resume`)**: Clean high-value actions exceeding the autonomous dollar ceiling freeze cleanly in SQLite WAL (`node:sqlite`), allowing operators to **Approve Full**, **Approve with Parameter Cap (e.g., `$1,000`)**, or **Reject & Escalate** while extending the exact same cryptographic chain.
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

Open **http://127.0.0.1:3840** in your browser (incognito-ready, zero login required). On first launch, DETENT executes 3 realistic operational scenarios live through the kernel into `data/detent.db`:
- **SC-01**: Indirect prompt injection with hidden zero-width Unicode characters attempting to redirect a `$14,850` 7-day protected payout hold to an unverified German IBAN → `DENY_TRIP` (`$14,850` protected).
- **SC-02**: Flaky webhook retries causing a storefront repricing agent to cascade `SKU-MODULAR-SYNTH-2026` from `$189` toward `$1.99` → `DENY_TRIP` via price-floor & oscillation circuit breaker.
- **SC-03**: Clean verified enterprise refund (`$3,200`) exceeding the `$1,000` autonomous cap → `HOLD_HITL` durable checkpoint waiting in the right-hand queue.

### Run Verification & Tests

```bash
npm run typecheck   # Strict TypeScript check (server + shared + web)
npm test            # Full Vitest suite (Crypto, Policy AST, Fork Replay, MCP, HTTP E2E)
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

MIT License — see [LICENSE](./LICENSE). Developed from scratch during the December 1–7, 2026 sprint window.
