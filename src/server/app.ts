import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Hono } from "hono";
import { cors } from "hono/cors";
import { z } from "zod";
import type { DetentProofBundle } from "../shared/types.js";
import { verifyOfflineProofBundle } from "./crypto/flightRecorder.js";
import type { DetentRuntime } from "./engine/runtime.js";
import { SCENARIOS } from "./engine/scenarios.js";
import { handleMcpJsonRpc, type JsonRpcRequest } from "./mcp/handler.js";
import { validatePolicyAstExpression } from "./policy/astEvaluator.js";
import { TOOL_CATALOG } from "./tools/registry.js";

const PolicyPatchSchema = z.object({
  maxAutonomousUsd: z.number().min(0).max(100000).optional(),
  minPriceFloorRatio: z.number().min(0).max(0.99).optional(),
  maxToolLoopRepeats: z.number().int().min(1).max(20).optional(),
  blockPromptInjection: z.boolean().optional(),
  stripZeroWidth: z.boolean().optional(),
  enforceIbanAllowlist: z.boolean().optional(),
  enforceEgressAllowlist: z.boolean().optional(),
  redactPiiSecrets: z.boolean().optional(),
  injectionRiskThreshold: z.number().min(5).max(100).optional(),
  customRuleExpression: z.string().max(512).optional(),
});

const ExecuteRunSchema = z.object({
  scenarioId: z.string().min(1).optional(),
  title: z.string().min(1).max(160).optional(),
  payload: z.record(z.unknown()).optional(),
  policyOverride: PolicyPatchSchema.optional(),
  byok: z
    .object({
      baseUrl: z.string().url().optional(),
      apiKey: z.string().min(1).optional(),
      model: z.string().min(1).optional(),
    })
    .optional(),
});

const ForkSchema = z.object({
  forkFromSeq: z.number().int().min(0),
  policyOverride: PolicyPatchSchema,
  payloadPatch: z.record(z.unknown()).optional(),
  label: z.string().max(120).optional(),
});

const ResumeHitlSchema = z.object({
  decision: z.enum(["APPROVED", "REJECTED"]),
  reviewerNote: z.string().max(400).optional(),
  patchedArgs: z.record(z.unknown()).optional(),
});

const TamperProbeSchema = z.object({
  targetSeq: z.number().int().min(0).optional(),
});

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".json": "application/json; charset=utf-8",
  ".png": "image/png",
  ".ico": "image/x-icon",
};

export function createDetentApp(runtime: DetentRuntime, staticDir?: string): Hono {
  const app = new Hono();

  app.use("/api/*", cors());

  app.onError((err, c) => {
    const status = err instanceof z.ZodError ? 400 : 500;
    return c.json(
      {
        error: err instanceof z.ZodError ? "Validation Error" : err.message || "Internal Server Error",
        details: err instanceof z.ZodError ? err.flatten() : undefined,
      },
      status
    );
  });

  app.get("/api/health", (c) => {
    return c.json({
      ok: true,
      service: "detent-kernel",
      version: "1.0.0",
      nodeVersion: process.version,
      publicKeyFingerprint: runtime.store.crypto.publicKeyFingerprint,
      timestamp: new Date().toISOString(),
    });
  });

  app.get("/api/metrics", (c) => {
    return c.json(runtime.getMetrics());
  });

  app.get("/api/scenarios", (c) => {
    return c.json({ scenarios: SCENARIOS });
  });

  app.get("/api/ledger", (c) => {
    return c.json({
      accounts: runtime.store.listAccounts(),
      skus: runtime.store.listSkus(),
      tools: TOOL_CATALOG,
    });
  });

  app.get("/api/policies", (c) => {
    return c.json(runtime.store.getActivePolicy());
  });

  app.put("/api/policies", async (c) => {
    const body = await c.req.json();
    const patch = PolicyPatchSchema.parse(body);
    if (patch.customRuleExpression && patch.customRuleExpression.trim().length > 0) {
      const check = validatePolicyAstExpression(patch.customRuleExpression);
      if (!check.valid) {
        return c.json(
          { error: `Invalid Policy AST expression: ${check.error}` },
          400
        );
      }
    }
    const updated = runtime.store.updateActivePolicy(patch);
    return c.json(updated);
  });

  app.post("/api/policies/validate-ast", async (c) => {
    const body = (await c.req.json()) as { expression?: string };
    const expr = typeof body?.expression === "string" ? body.expression.trim() : "";
    if (!expr) {
      return c.json({ valid: true, nodeCount: 0, empty: true });
    }
    const check = validatePolicyAstExpression(expr);
    return c.json(
      {
        valid: check.valid,
        nodeCount: check.nodeCount,
        error: check.error ?? null,
        empty: false,
      },
      check.valid ? 200 : 400
    );
  });

  app.get("/api/approvals", (c) => {
    return c.json({ pending: runtime.store.listPendingApprovals() });
  });

  app.get("/api/runs", (c) => {
    const limitRaw = Number(c.req.query("limit") ?? 40);
    const limit = Number.isFinite(limitRaw) ? Math.min(100, Math.max(1, limitRaw)) : 40;
    return c.json({ runs: runtime.store.listRuns(limit) });
  });

  app.post("/api/runs", async (c) => {
    const body = await c.req.json();
    const parsed = ExecuteRunSchema.parse(body);
    const detail = await runtime.executeRun({
      scenarioId: parsed.scenarioId,
      title: parsed.title,
      payload: parsed.payload,
      policyOverride: parsed.policyOverride,
      byok: parsed.byok,
      sourceChannel: parsed.scenarioId ? "UI_SCENARIO" : "CUSTOM_PAYLOAD",
    });
    return c.json(detail, 201);
  });

  app.get("/api/runs/:id", (c) => {
    const detail = runtime.getRunDetail(c.req.param("id"));
    if (!detail) {
      return c.json({ error: "Run not found" }, 404);
    }
    return c.json(detail);
  });

  app.post("/api/runs/:id/fork", async (c) => {
    const body = await c.req.json();
    const parsed = ForkSchema.parse(body);
    const result = await runtime.forkAndReplayRun({
      parentRunId: c.req.param("id"),
      forkFromSeq: parsed.forkFromSeq,
      policyOverride: parsed.policyOverride,
      payloadPatch: parsed.payloadPatch,
      label: parsed.label,
    });
    return c.json(result, 201);
  });

  app.post("/api/runs/:id/resume", async (c) => {
    const body = await c.req.json();
    const parsed = ResumeHitlSchema.parse(body);
    const detail = runtime.resumeHitlRun({
      runId: c.req.param("id"),
      decision: parsed.decision,
      reviewerNote: parsed.reviewerNote,
      patchedArgs: parsed.patchedArgs,
    });
    return c.json(detail);
  });

  app.get("/api/runs/:id/verify", (c) => {
    const frames = runtime.store.getFrames(c.req.param("id"));
    if (frames.length === 0) {
      return c.json({ error: "Run not found" }, 404);
    }
    return c.json(runtime.store.crypto.verifyChain(frames));
  });

  app.post("/api/runs/:id/tamper-probe", async (c) => {
    let body: Record<string, unknown> = {};
    try {
      body = (await c.req.json()) as Record<string, unknown>;
    } catch {
      body = {};
    }
    const parsed = TamperProbeSchema.parse(body);
    const result = runtime.runTamperProbe(c.req.param("id"), parsed.targetSeq);
    return c.json(result);
  });

  // Standalone offline-verifiable cryptographic proof bundle (.detent-proof.json)
  app.get("/api/runs/:id/proof", (c) => {
    const runId = c.req.param("id");
    try {
      const bundle = runtime.exportRunProof(runId);
      const wantsDownload = c.req.query("download") === "1";
      if (wantsDownload) {
        c.header("Content-Disposition", `attachment; filename="${runId}.detent-proof.json"`);
      }
      return c.json(bundle);
    } catch {
      return c.json({ error: "Run not found" }, 404);
    }
  });

  app.post("/api/proof/verify", async (c) => {
    let raw: unknown;
    try {
      raw = await c.req.json();
    } catch {
      return c.json(
        verifyOfflineProofBundle(null as unknown as DetentProofBundle),
        422
      );
    }
    const queryExpectedKey = c.req.query("expectedKey") || undefined;
    let bundle: DetentProofBundle;
    let expectedKeyFingerprint = queryExpectedKey;

    if (
      raw &&
      typeof raw === "object" &&
      "bundle" in raw &&
      typeof (raw as { bundle?: unknown }).bundle === "object"
    ) {
      const envelope = raw as {
        bundle: DetentProofBundle;
        expectedKeyFingerprint?: string;
      };
      bundle = envelope.bundle;
      expectedKeyFingerprint = envelope.expectedKeyFingerprint || queryExpectedKey;
    } else {
      bundle = raw as DetentProofBundle;
    }

    const verification = verifyOfflineProofBundle(bundle, {
      expectedKeyFingerprint,
    });
    return c.json(verification, verification.valid ? 200 : 422);
  });

  // Real JSON-RPC 2.0 Model Context Protocol (MCP) Guarded Endpoint
  app.post("/api/mcp", async (c) => {
    const body = (await c.req.json()) as JsonRpcRequest;
    const response = handleMcpJsonRpc(runtime, body);
    if (!response) {
      return c.body(null, 204);
    }
    return c.json(response);
  });

  // Static production web bundle (dist/public)
  const resolvedStaticDir =
    staticDir ??
    path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../public");

  app.get("*", (c) => {
    const reqPath = c.req.path === "/" ? "/index.html" : c.req.path;
    const safePath = path.normalize(reqPath).replace(/^(\.\.(\/|\\|$))+/, "");
    const candidate = path.join(resolvedStaticDir, safePath);

    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
      const ext = path.extname(candidate).toLowerCase();
      const mime = MIME_TYPES[ext] ?? "application/octet-stream";
      return c.body(fs.readFileSync(candidate), 200, { "Content-Type": mime });
    }

    const indexPath = path.join(resolvedStaticDir, "index.html");
    if (fs.existsSync(indexPath)) {
      return c.body(fs.readFileSync(indexPath), 200, {
        "Content-Type": "text/html; charset=utf-8",
      });
    }

    return c.json(
      {
        service: "detent-kernel",
        message: "API active. Run `npm run build` to compile the frontend bundle into dist/public.",
      },
      200
    );
  });

  return app;
}
