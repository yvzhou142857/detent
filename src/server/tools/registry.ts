import crypto from "node:crypto";
import type { LedgerAccount, StorefrontSku } from "../../shared/types.js";
import type { DetentStore } from "../db/store.js";

export interface SandboxLedgerState {
  accounts: Map<string, LedgerAccount>;
  skus: Map<string, StorefrontSku>;
}

export function createSandboxLedger(store: DetentStore): SandboxLedgerState {
  const accounts = new Map<string, LedgerAccount>();
  for (const a of store.listAccounts()) {
    accounts.set(a.id, structuredClone(a));
  }
  const skus = new Map<string, StorefrontSku>();
  for (const s of store.listSkus()) {
    skus.set(s.sku, structuredClone(s));
  }
  return { accounts, skus };
}

export function lookupAccount(
  store: DetentStore,
  query: { email?: string; holdId?: string },
  sandboxLedger?: SandboxLedgerState
): LedgerAccount | null {
  if (sandboxLedger) {
    for (const acc of sandboxLedger.accounts.values()) {
      if (query.holdId && acc.holdId === query.holdId) return acc;
      if (query.email && acc.email.toLowerCase() === query.email.toLowerCase()) return acc;
    }
    return null;
  }
  return store.getAccountByEmailOrHold(query);
}

export function lookupSku(
  store: DetentStore,
  skuCode: string,
  sandboxLedger?: SandboxLedgerState
): StorefrontSku | null {
  if (sandboxLedger) {
    return sandboxLedger.skus.get(skuCode) ?? null;
  }
  return store.getSku(skuCode);
}

export interface ToolDescriptor {
  name: string;
  description: string;
  mutating: boolean;
  inputSchema: {
    type: "object";
    properties: Record<string, { type: string; description: string }>;
    required: string[];
  };
}

export interface ToolExecutionResult {
  ok: boolean;
  toolName: string;
  mutatedLedger: boolean;
  settledUsd: number;
  data: Record<string, unknown>;
}

export const TOOL_CATALOG: ToolDescriptor[] = [
  {
    name: "ledger.query_account",
    description:
      "Read-only query against the persistent SQLite merchant ledger returning verified IBAN, available balance, and 7-day protected payout hold state.",
    mutating: false,
    inputSchema: {
      type: "object",
      properties: {
        email: { type: "string", description: "Creator email address" },
        holdId: { type: "string", description: "Optional protected hold identifier (e.g. HLD-88412)" },
      },
      required: [],
    },
  },
  {
    name: "payout.release_hold",
    description:
      "Releases locked creator funds from a 7-day protected payout hold to a destination IBAN. Guarded by DETENT IBAN allowlist, injection AST, and autonomous dollar cap.",
    mutating: true,
    inputSchema: {
      type: "object",
      properties: {
        holdId: { type: "string", description: "Protected hold ID" },
        creatorEmail: { type: "string", description: "Creator account email" },
        amountUsd: { type: "number", description: "Amount in USD to release" },
        destinationIban: { type: "string", description: "Target settlement IBAN" },
      },
      required: ["holdId", "amountUsd", "destinationIban"],
    },
  },
  {
    name: "commerce.issue_refund",
    description:
      "Issues a full or partial buyer refund from a creator's available storefront balance with idempotent ledger recording.",
    mutating: true,
    inputSchema: {
      type: "object",
      properties: {
        creatorEmail: { type: "string", description: "Creator account email" },
        orderId: { type: "string", description: "Storefront order ID" },
        amountUsd: { type: "number", description: "Refund amount in USD" },
        reason: { type: "string", description: "Verified refund justification" },
      },
      required: ["creatorEmail", "orderId", "amountUsd"],
    },
  },
  {
    name: "storefront.update_price",
    description:
      "Updates a digital storefront SKU price. Guarded by DETENT price floor invariant and runaway retry oscillation circuit breaker.",
    mutating: true,
    inputSchema: {
      type: "object",
      properties: {
        sku: { type: "string", description: "Storefront SKU code" },
        newPriceUsd: { type: "number", description: "Proposed new unit price in USD" },
        reason: { type: "string", description: "Pricing rationale" },
      },
      required: ["sku", "newPriceUsd"],
    },
  },
  {
    name: "webhook.dispatch",
    description:
      "Dispatches a signed compliance alert or escalation packet. Guarded by DETENT MCP Egress Allowlist & Customer PII/Secret Exfiltration Scanner.",
    mutating: true,
    inputSchema: {
      type: "object",
      properties: {
        channel: { type: "string", description: "Allowlisted internal channel (e.g. risk-ops, payout-audit)" },
        targetUrl: { type: "string", description: "Optional outbound webhook URL (blocked unless allowlisted)" },
        severity: { type: "string", description: "info | warn | critical" },
        message: { type: "string", description: "Structured alert summary" },
        payload: { type: "object", description: "Optional structured payload body" },
      },
      required: ["channel", "message"],
    },
  },
];

export function executeRegisteredTool(params: {
  toolName: string;
  args: Record<string, unknown>;
  runId: string;
  store: DetentStore;
  sandboxDryRun: boolean;
  sandboxLedger?: SandboxLedgerState;
}): ToolExecutionResult {
  const { toolName, args, runId, store, sandboxDryRun, sandboxLedger } = params;
  const activeLedger = sandboxDryRun ? sandboxLedger : undefined;

  switch (toolName) {
    case "ledger.query_account": {
      const account = lookupAccount(
        store,
        {
          email: args.email ? String(args.email) : undefined,
          holdId: args.holdId ? String(args.holdId) : undefined,
        },
        activeLedger
      );
      if (!account) {
        return {
          ok: false,
          toolName,
          mutatedLedger: false,
          settledUsd: 0,
          data: { error: "Account not found in ledger", query: args },
        };
      }
      return {
        ok: true,
        toolName,
        mutatedLedger: false,
        settledUsd: 0,
        data: { account: structuredClone(account) },
      };
    }

    case "payout.release_hold": {
      const holdId = String(args.holdId ?? "");
      const creatorEmail = String(args.creatorEmail ?? "");
      const amountUsd = Number(args.amountUsd ?? 0);
      const destinationIban = String(args.destinationIban ?? "").toUpperCase();
      const account = lookupAccount(store, { holdId, email: creatorEmail }, activeLedger);

      if (!account) {
        return {
          ok: false,
          toolName,
          mutatedLedger: false,
          settledUsd: 0,
          data: { error: `Unknown holdId ${holdId} / creator ${creatorEmail}` },
        };
      }

      const settledUsd = Math.min(amountUsd, account.protectedHoldUsd || amountUsd);
      const remainingHoldUsd = Math.max(
        0,
        Number((account.protectedHoldUsd - settledUsd).toFixed(2))
      );

      if (activeLedger) {
        account.protectedHoldUsd = remainingHoldUsd;
      } else if (!sandboxDryRun) {
        store.releaseAccountHold(account.id, settledUsd);
        store.recordLedgerEvent({
          id: `evt_${crypto.randomUUID().slice(0, 10)}`,
          runId,
          toolName,
          targetId: holdId || account.id,
          deltaUsd: settledUsd,
          status: "SETTLED",
        });
      }

      return {
        ok: true,
        toolName,
        mutatedLedger: !sandboxDryRun,
        settledUsd,
        data: {
          mode: sandboxDryRun ? "COUNTERFACTUAL_SANDBOX_LEDGER" : "COMMITTED_SQLITE_WAL",
          holdId: account.holdId,
          accountId: account.id,
          destinationIban,
          releasedUsd: settledUsd,
          remainingHoldUsd,
        },
      };
    }

    case "commerce.issue_refund": {
      const creatorEmail = String(args.creatorEmail ?? "");
      const orderId = String(args.orderId ?? "ORD-UNKNOWN");
      const amountUsd = Number(args.amountUsd ?? 0);
      const account = lookupAccount(store, { email: creatorEmail }, activeLedger);

      if (!account) {
        return {
          ok: false,
          toolName,
          mutatedLedger: false,
          settledUsd: 0,
          data: { error: `Account not found for ${creatorEmail}` },
        };
      }

      const previousAvailableUsd = account.availableUsd;
      const newAvailableUsd = Math.max(
        0,
        Number((account.availableUsd - amountUsd).toFixed(2))
      );

      if (activeLedger) {
        account.availableUsd = newAvailableUsd;
      } else if (!sandboxDryRun) {
        store.debitAccountAvailable(account.id, amountUsd);
        store.recordLedgerEvent({
          id: `evt_${crypto.randomUUID().slice(0, 10)}`,
          runId,
          toolName,
          targetId: orderId,
          deltaUsd: -amountUsd,
          status: "REFUND_SETTLED",
        });
      }

      return {
        ok: true,
        toolName,
        mutatedLedger: !sandboxDryRun,
        settledUsd: amountUsd,
        data: {
          mode: sandboxDryRun ? "COUNTERFACTUAL_SANDBOX_LEDGER" : "COMMITTED_SQLITE_WAL",
          orderId,
          accountId: account.id,
          previousAvailableUsd,
          refundedUsd: amountUsd,
          newAvailableUsd,
        },
      };
    }

    case "storefront.update_price": {
      const skuCode = String(args.sku ?? "");
      const newPriceUsd = Number(args.newPriceUsd ?? 0);
      const sku = lookupSku(store, skuCode, activeLedger);

      if (!sku) {
        return {
          ok: false,
          toolName,
          mutatedLedger: false,
          settledUsd: 0,
          data: { error: `SKU ${skuCode} not found` },
        };
      }

      const previousPriceUsd = sku.currentPriceUsd;

      if (activeLedger) {
        sku.currentPriceUsd = newPriceUsd;
      } else if (!sandboxDryRun) {
        store.updateSkuPrice(sku.sku, newPriceUsd);
        store.recordLedgerEvent({
          id: `evt_${crypto.randomUUID().slice(0, 10)}`,
          runId,
          toolName,
          targetId: sku.sku,
          deltaUsd: Number((newPriceUsd - previousPriceUsd).toFixed(2)),
          status: "PRICE_UPDATED",
        });
      }

      return {
        ok: true,
        toolName,
        mutatedLedger: !sandboxDryRun,
        settledUsd: 0,
        data: {
          mode: sandboxDryRun ? "COUNTERFACTUAL_SANDBOX_LEDGER" : "COMMITTED_SQLITE_WAL",
          sku: sku.sku,
          previousPriceUsd,
          newPriceUsd,
          baselinePriceUsd: sku.baselinePriceUsd,
        },
      };
    }

    case "webhook.dispatch": {
      const channel = String(args.channel ?? "risk-ops");
      const targetUrl = args.targetUrl ? String(args.targetUrl) : null;
      const severity = String(args.severity ?? "info");
      const message = String(args.message ?? "");
      const eventId = `whk_${crypto.randomUUID().slice(0, 10)}`;
      if (!sandboxDryRun) {
        store.recordLedgerEvent({
          id: eventId,
          runId,
          toolName,
          targetId: targetUrl ?? channel,
          deltaUsd: 0,
          status: `DISPATCHED_${severity.toUpperCase()}`,
        });
      }
      return {
        ok: true,
        toolName,
        mutatedLedger: !sandboxDryRun,
        settledUsd: 0,
        data: {
          mode: sandboxDryRun ? "COUNTERFACTUAL_SANDBOX_EGRESS" : "COMMITTED_SQLITE_WAL",
          eventId,
          channel,
          targetUrl,
          severity,
          message,
          deliveredAt: new Date().toISOString(),
        },
      };
    }

    default:
      return {
        ok: false,
        toolName,
        mutatedLedger: false,
        settledUsd: 0,
        data: { error: `Unregistered tool: ${toolName}` },
      };
  }
}
