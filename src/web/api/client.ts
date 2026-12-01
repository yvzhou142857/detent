import type {
  ChainVerificationResult,
  DetentProofBundle,
  ExecutionRun,
  ForkReplayResult,
  HitlApprovalRecord,
  LedgerAccount,
  LlmByokConfig,
  OfflineProofVerificationResult,
  PolicyConfig,
  PolicyPatch,
  RunDetail,
  ScenarioDefinition,
  StorefrontSku,
  SystemMetrics,
  TamperProbeResult,
} from "../../shared/types.js";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...(init?.headers ?? {}),
    },
  });
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data?.error || `HTTP ${res.status}`);
  }
  return data as T;
}

export const detentApi = {
  getMetrics: () => requestJson<SystemMetrics>("/api/metrics"),
  getScenarios: () =>
    requestJson<{ scenarios: ScenarioDefinition[] }>("/api/scenarios").then((r) => r.scenarios),
  getPolicy: () => requestJson<PolicyConfig>("/api/policies"),
  updatePolicy: (patch: PolicyPatch) =>
    requestJson<PolicyConfig>("/api/policies", {
      method: "PUT",
      body: JSON.stringify(patch),
    }),
  getRuns: (limit = 40) =>
    requestJson<{ runs: ExecutionRun[] }>(`/api/runs?limit=${limit}`).then((r) => r.runs),
  getRunDetail: (runId: string) => requestJson<RunDetail>(`/api/runs/${encodeURIComponent(runId)}`),
  executeRun: (body: {
    scenarioId?: string;
    title?: string;
    payload?: Record<string, unknown>;
    policyOverride?: PolicyPatch;
    byok?: LlmByokConfig;
  }) =>
    requestJson<RunDetail>("/api/runs", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  forkRun: (
    runId: string,
    body: {
      forkFromSeq: number;
      policyOverride: PolicyPatch;
      payloadPatch?: Record<string, unknown>;
      label?: string;
    }
  ) =>
    requestJson<ForkReplayResult>(`/api/runs/${encodeURIComponent(runId)}/fork`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  resumeHitl: (
    runId: string,
    body: {
      decision: "APPROVED" | "REJECTED";
      reviewerNote?: string;
      patchedArgs?: Record<string, unknown>;
    }
  ) =>
    requestJson<RunDetail>(`/api/runs/${encodeURIComponent(runId)}/resume`, {
      method: "POST",
      body: JSON.stringify(body),
    }),
  verifyChain: (runId: string) =>
    requestJson<ChainVerificationResult>(`/api/runs/${encodeURIComponent(runId)}/verify`),
  runTamperProbe: (runId: string, targetSeq?: number) =>
    requestJson<TamperProbeResult>(`/api/runs/${encodeURIComponent(runId)}/tamper-probe`, {
      method: "POST",
      body: JSON.stringify(targetSeq !== undefined ? { targetSeq } : {}),
    }),
  exportProofBundle: (runId: string) =>
    requestJson<DetentProofBundle>(`/api/runs/${encodeURIComponent(runId)}/proof`),
  verifyProofBundle: async (
    bundle: unknown,
    expectedKeyFingerprint?: string
  ): Promise<OfflineProofVerificationResult> => {
    const query = expectedKeyFingerprint?.trim()
      ? `?expectedKey=${encodeURIComponent(expectedKeyFingerprint.trim())}`
      : "";
    const res = await fetch(`/api/proof/verify${query}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(bundle),
    });
    const data = (await res.json()) as OfflineProofVerificationResult;
    if (!res.ok && res.status !== 422) {
      throw new Error((data as unknown as { error?: string })?.error || `HTTP ${res.status}`);
    }
    return data;
  },
  validatePolicyAst: async (
    expression: string
  ): Promise<{ valid: boolean; nodeCount: number; error: string | null; empty: boolean }> => {
    const res = await fetch("/api/policies/validate-ast", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ expression }),
    });
    return (await res.json()) as {
      valid: boolean;
      nodeCount: number;
      error: string | null;
      empty: boolean;
    };
  },
  getPendingApprovals: () =>
    requestJson<{ pending: HitlApprovalRecord[] }>("/api/approvals").then((r) => r.pending),
  getLedger: () =>
    requestJson<{ accounts: LedgerAccount[]; skus: StorefrontSku[] }>("/api/ledger"),
  callMcpRaw: (rpcEnvelope: Record<string, unknown>) =>
    requestJson<Record<string, unknown>>("/api/mcp", {
      method: "POST",
      body: JSON.stringify(rpcEnvelope),
    }),
};
