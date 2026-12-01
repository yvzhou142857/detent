import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  FlightRecorderCrypto,
  verifyOfflineProofBundle,
} from "../src/server/crypto/flightRecorder.js";
import { DetentStore } from "../src/server/db/store.js";
import { DetentRuntime } from "../src/server/engine/runtime.js";

describe("Offline .detent-proof.json Bundle & Independent CLI Verifier", () => {
  it("exports a self-contained Ed25519 proof bundle and verifies completely offline", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);
    const detail = await runtime.executeRun({ scenarioId: "sc_payout_injection" });

    const bundle = runtime.exportRunProof(detail.run.id);
    expect(bundle.schemaVersion).toBe("detent.proof.v1");
    expect(bundle.publicKeyPem).toContain("BEGIN PUBLIC KEY");
    expect(bundle.bundleDigestSha256).toHaveLength(64);
    expect(bundle.frames.length).toBe(detail.frames.length);

    // Close DB completely before verifying offline!
    store.close();

    const result = verifyOfflineProofBundle(bundle);
    expect(result.valid).toBe(true);
    expect(result.fingerprintMatch).toBe(true);
    expect(result.bundleDigestMatch).toBe(true);
    expect(result.headHashMatch).toBe(true);
    expect(result.chainVerification.valid).toBe(true);
    expect(result.errors).toEqual([]);
  });

  it("detects single-byte frame tampering offline via SHA-256 and Ed25519", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);
    const detail = await runtime.executeRun({ scenarioId: "sc_mcp_pii_exfil" });
    const bundle = runtime.exportRunProof(detail.run.id);
    store.close();

    const forged = structuredClone(bundle);
    const gate = forged.frames.find((f) => f.kind === "POLICY_KERNEL" && f.verdict === "DENY_TRIP")!;
    gate.verdict = "ALLOW";
    gate.protectedUsd = 0;

    const result = verifyOfflineProofBundle(forged);
    expect(result.valid).toBe(false);
    expect(result.bundleDigestMatch).toBe(false);
    expect(result.chainVerification.valid).toBe(false);
    expect(result.chainVerification.firstBrokenSeq).toBe(gate.seq);
  });

  it("detects forged run summary metadata via top-level bundleDigestSha256", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);
    const detail = await runtime.executeRun({ scenarioId: "sc_repricing_loop" });
    const bundle = runtime.exportRunProof(detail.run.id);
    store.close();

    const forged = structuredClone(bundle);
    forged.run.protectedUsd = 0;

    const result = verifyOfflineProofBundle(forged);
    expect(result.valid).toBe(false);
    expect(result.bundleDigestMatch).toBe(false);
    expect(result.errors.some((e) => e.includes("bundleDigestSha256"))).toBe(true);
  });

  it("rejects proof bundle if embedded Ed25519 public key is substituted", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);
    const detail = await runtime.executeRun({ scenarioId: "sc_payout_injection" });
    const bundle = runtime.exportRunProof(detail.run.id);
    store.close();

    const attackerCrypto = new FlightRecorderCrypto();
    const forged = structuredClone(bundle);
    forged.publicKeyPem = attackerCrypto.exportKeyPair().publicKeyPem;

    const result = verifyOfflineProofBundle(forged);
    expect(result.valid).toBe(false);
    expect(result.fingerprintMatch).toBe(false);
    expect(result.chainVerification.valid).toBe(false);
  });

  it("rejects truncated proof bundles where terminal frame no longer matches run header", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);
    const detail = await runtime.executeRun({ scenarioId: "sc_payout_injection" });
    const bundle = runtime.exportRunProof(detail.run.id);
    store.close();

    const truncated = structuredClone(bundle);
    truncated.frames.pop();

    const result = verifyOfflineProofBundle(truncated);
    expect(result.valid).toBe(false);
    expect(result.headHashMatch).toBe(false);
  });

  it("executes standalone CLI verifier returning exit 0 on valid bundle and exit 1 on tampered bundle", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);
    const detail = await runtime.executeRun({ scenarioId: "sc_payout_injection" });
    const bundle = runtime.exportRunProof(detail.run.id);
    store.close();

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "detent-cli-"));
    const validPath = path.join(tmpDir, `${detail.run.id}.detent-proof.json`);
    const tamperedPath = path.join(tmpDir, "tampered.detent-proof.json");
    fs.writeFileSync(validPath, JSON.stringify(bundle, null, 2));

    const tampered = structuredClone(bundle);
    tampered.frames[2]!.riskScore = 0;
    fs.writeFileSync(tamperedPath, JSON.stringify(tampered, null, 2));

    try {
      const cliEntry = path.resolve(process.cwd(), "src/server/cli/verifyProof.ts");
      const tsxBin = path.resolve(process.cwd(), "node_modules/.bin/tsx");

      const okOut = execFileSync(tsxBin, [cliEntry, validPath, "--json"], {
        encoding: "utf8",
      });
      const okJson = JSON.parse(okOut) as { valid: boolean; checkedFrames: number };
      expect(okJson.valid).toBe(true);
      expect(okJson.checkedFrames).toBe(bundle.frames.length);

      let failedCode = 0;
      let failedOut = "";
      try {
        execFileSync(tsxBin, [cliEntry, tamperedPath, "--json"], {
          encoding: "utf8",
        });
      } catch (err) {
        const execErr = err as { status?: number; stdout?: string };
        failedCode = execErr.status ?? 0;
        failedOut = String(execErr.stdout ?? "");
      }
      expect(failedCode).toBe(1);
      expect(JSON.parse(failedOut).valid).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
