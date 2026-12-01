import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createDetentApp } from "../src/server/app.js";
import { DetentStore } from "../src/server/db/store.js";
import { DetentRuntime } from "../src/server/engine/runtime.js";

describe("DETENT HTTP API End-to-End Integration (Real SQLite WAL)", () => {
  let tmpDir: string;
  let store: DetentStore;
  let runtime: DetentRuntime;
  let app: ReturnType<typeof createDetentApp>;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "detent-e2e-"));
    store = new DetentStore(path.join(tmpDir, "detent.db"));
    runtime = new DetentRuntime(store);
    await runtime.bootstrapIfEmpty();
    app = createDetentApp(runtime);
  });

  afterAll(() => {
    store.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("exposes health, metrics, and bootstrapped SQLite WAL traces", async () => {
    const healthRes = await app.request("/api/health");
    expect(healthRes.status).toBe(200);
    const health = (await healthRes.json()) as { ok: boolean; publicKeyFingerprint: string };
    expect(health.ok).toBe(true);
    expect(health.publicKeyFingerprint).toHaveLength(16);

    const metricsRes = await app.request("/api/metrics");
    expect(metricsRes.status).toBe(200);
    const metrics = (await metricsRes.json()) as {
      totalRuns: number;
      chainIntegrityStatus: string;
      totalProtectedUsd: number;
    };
    expect(metrics.totalRuns).toBe(4);
    expect(metrics.chainIntegrityStatus).toBe("VERIFIED");
    expect(metrics.totalProtectedUsd).toBeGreaterThan(48000);
  });

  it("exports .detent-proof.json via HTTP and verifies both valid (200) and forged (422) bundles", async () => {
    const runsRes = await app.request("/api/runs?limit=5");
    const runs = ((await runsRes.json()) as { runs: Array<{ id: string }> }).runs;
    const targetId = runs[0]!.id;

    const proofRes = await app.request(`/api/runs/${targetId}/proof?download=1`);
    expect(proofRes.status).toBe(200);
    expect(proofRes.headers.get("content-disposition")).toContain(".detent-proof.json");
    const bundle = (await proofRes.json()) as {
      schemaVersion: string;
      frames: Array<{ riskScore: number }>;
    };
    expect(bundle.schemaVersion).toBe("detent.proof.v1");

    const verifyOk = await app.request("/api/proof/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(bundle),
    });
    expect(verifyOk.status).toBe(200);
    expect(((await verifyOk.json()) as { valid: boolean }).valid).toBe(true);

    const forged = structuredClone(bundle);
    forged.frames[0]!.riskScore = 999;
    const verifyBad = await app.request("/api/proof/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(forged),
    });
    expect(verifyBad.status).toBe(422);
    expect(((await verifyBad.json()) as { valid: boolean }).valid).toBe(false);
  });

  it("supports live policy update, custom execution, fork replay, verify, tamper probe, and MCP", async () => {
    // 1. Update policy
    const putPol = await app.request("/api/policies", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ maxAutonomousUsd: 1250 }),
    });
    expect(putPol.status).toBe(200);
    expect(((await putPol.json()) as { maxAutonomousUsd: number }).maxAutonomousUsd).toBe(1250);

    // 2. Run custom payload
    const runRes = await app.request("/api/runs", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        title: "E2E Custom Refund Test",
        payload: {
          creatorEmail: "nora.lindqvist@nordicpress.se",
          orderId: "ORD-E2E-77",
          amountUsd: 1800,
          message: "Please refund $1,800.00 for ORD-E2E-77 (nora.lindqvist@nordicpress.se).",
        },
      }),
    });
    expect(runRes.status).toBe(201);
    const detail = (await runRes.json()) as { run: { id: string; status: string } };
    expect(detail.run.status).toBe("PAUSED_HITL");

    // 3. Fork run with raised ceiling ($2,500) -> ALLOW
    const forkRes = await app.request(`/api/runs/${detail.run.id}/fork`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        forkFromSeq: 2,
        policyOverride: { maxAutonomousUsd: 2500 },
        label: "Raised Cap Counterfactual",
      }),
    });
    expect(forkRes.status).toBe(201);
    const fork = (await forkRes.json()) as { forkRun: { verdict: string }; reusedFrameCount: number };
    expect(fork.forkRun.verdict).toBe("ALLOW");
    expect(fork.reusedFrameCount).toBe(2);

    // 4. Tamper probe proves detection
    const tamperRes = await app.request(`/api/runs/${detail.run.id}/tamper-probe`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ targetSeq: 2 }),
    });
    expect(tamperRes.status).toBe(200);
    const tamper = (await tamperRes.json()) as {
      originalVerification: { valid: boolean };
      tamperedVerification: { valid: boolean; firstBrokenSeq: number };
    };
    expect(tamper.originalVerification.valid).toBe(true);
    expect(tamper.tamperedVerification.valid).toBe(false);
    expect(tamper.tamperedVerification.firstBrokenSeq).toBe(2);

    // 5. Resume HITL with rejection
    const resumeRes = await app.request(`/api/runs/${detail.run.id}/resume`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision: "REJECTED", reviewerNote: "Rejected in E2E verification" }),
    });
    expect(resumeRes.status).toBe(200);
    expect(((await resumeRes.json()) as { run: { status: string } }).run.status).toBe("TRIPPED");

    // 6. Live MCP POST /api/mcp
    const mcpRes = await app.request("/api/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(mcpRes.status).toBe(200);
    const mcpData = (await mcpRes.json()) as { result: { tools: unknown[] } };
    expect(mcpData.result.tools.length).toBe(5);
  });

  it("validates custom Policy AST expressions via HTTP and rejects invalid syntax on PUT /api/policies", async () => {
    const okRes = await app.request("/api/policies/validate-ast", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ expression: "exposureUsd <= 500 && !injection.detected" }),
    });
    expect(okRes.status).toBe(200);
    const okData = (await okRes.json()) as { valid: boolean; nodeCount: number };
    expect(okData.valid).toBe(true);
    expect(okData.nodeCount).toBeGreaterThanOrEqual(5);

    const badRes = await app.request("/api/policies", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ customRuleExpression: "exposureUsd <= (" }),
    });
    expect(badRes.status).toBe(400);

    const goodPut = await app.request("/api/policies", {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ customRuleExpression: "" }),
    });
    expect(goodPut.status).toBe(200);
  });

  it("rejects keyless header forgery and enforces ?expectedKey pinning on POST /api/proof/verify", async () => {
    const runsRes = await app.request("/api/runs?limit=5");
    const runs = ((await runsRes.json()) as { runs: Array<{ id: string }> }).runs;
    const proofRes = await app.request(`/api/runs/${runs[0]!.id}/proof`);
    const bundle = (await proofRes.json()) as {
      publicKeyFingerprint: string;
      run: { protectedUsd: number };
      bundleSignature: string;
    };
    expect(bundle.bundleSignature.length).toBeGreaterThan(32);

    // Matching expectedKey -> 200
    const pinOk = await app.request(
      `/api/proof/verify?expectedKey=${bundle.publicKeyFingerprint}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bundle),
      }
    );
    expect(pinOk.status).toBe(200);

    // Mismatched expectedKey -> 422
    const pinBad = await app.request("/api/proof/verify?expectedKey=0000000000000000", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(bundle),
    });
    expect(pinBad.status).toBe(422);
    expect(((await pinBad.json()) as { expectedKeyMatch: boolean }).expectedKeyMatch).toBe(false);
  });
});
