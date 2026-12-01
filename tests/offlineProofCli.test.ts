import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "vitest";
import {
  canonicalize,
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

  it("blocks keyless run-header forgery even when attacker recomputes bundleDigestSha256 (CLI exit 1)", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);
    const detail = await runtime.executeRun({ scenarioId: "sc_payout_injection" });
    const bundle = runtime.exportRunProof(detail.run.id);
    store.close();

    // Adversarial attack: forge run header WITHOUT the Ed25519 private key and recompute SHA-256 digest!
    const forged = structuredClone(bundle);
    forged.run.protectedUsd = 9999999;
    forged.run.verdict = "ALLOW";
    forged.run.summary = "FORGED BY ATTACKER WITHOUT PRIVATE KEY";
    forged.bundleDigestSha256 = crypto
      .createHash("sha256")
      .update(
        canonicalize({
          schemaVersion: forged.schemaVersion,
          exportedAt: forged.exportedAt,
          publicKeyPem: forged.publicKeyPem,
          publicKeyFingerprint: forged.publicKeyFingerprint,
          run: forged.run,
          frames: forged.frames,
        })
      )
      .digest("hex");

    const check = verifyOfflineProofBundle(forged);
    expect(check.valid).toBe(false);
    expect(check.bundleDigestMatch).toBe(true);
    expect(check.bundleSignatureValid).toBe(false);
    expect(check.errors.some((e) => e.includes("bundleSignature"))).toBe(true);

    // Confirm real CLI subprocess returns exit code 1
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "detent-forge-"));
    const forgedPath = path.join(tmpDir, "forged-header.detent-proof.json");
    fs.writeFileSync(forgedPath, JSON.stringify(forged, null, 2));
    try {
      const cliEntry = path.resolve(process.cwd(), "src/server/cli/verifyProof.ts");
      const tsxBin = path.resolve(process.cwd(), "node_modules/.bin/tsx");
      let exitCode = 0;
      let stdout = "";
      try {
        execFileSync(tsxBin, [cliEntry, forgedPath, "--json"], { encoding: "utf8" });
      } catch (err) {
        const execErr = err as { status?: number; stdout?: string };
        exitCode = execErr.status ?? 0;
        stdout = String(execErr.stdout ?? "");
      }
      expect(exitCode).toBe(1);
      expect(JSON.parse(stdout).bundleSignatureValid).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("rejects cross-run frame splice where frame.runId !== bundle.run.id", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);
    const runA = await runtime.executeRun({ scenarioId: "sc_payout_injection" });
    const runB = await runtime.executeRun({ scenarioId: "sc_mcp_pii_exfil" });
    const bundleA = runtime.exportRunProof(runA.run.id);
    const bundleB = runtime.exportRunProof(runB.run.id);
    store.close();

    // Splice valid Ed25519-signed frames from runB onto runA's header
    const spliced = structuredClone(bundleA);
    spliced.frames = bundleB.frames;
    spliced.run.chainHeadHash = bundleB.run.chainHeadHash;
    spliced.run.frameCount = bundleB.frames.length;

    const result = verifyOfflineProofBundle(spliced);
    expect(result.valid).toBe(false);
    expect(result.runIdConsistencyMatch).toBe(false);
    expect(result.errors.some((e) => e.includes("Cross-run frame splice"))).toBe(true);
  });

  it("enforces --expected-key signer fingerprint pinning in CLI (exit 0 match / exit 1 mismatch)", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);
    const detail = await runtime.executeRun({ scenarioId: "sc_payout_injection" });
    const bundle = runtime.exportRunProof(detail.run.id);
    store.close();

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "detent-pin-"));
    const proofPath = path.join(tmpDir, "valid.detent-proof.json");
    fs.writeFileSync(proofPath, JSON.stringify(bundle, null, 2));

    try {
      const cliEntry = path.resolve(process.cwd(), "src/server/cli/verifyProof.ts");
      const tsxBin = path.resolve(process.cwd(), "node_modules/.bin/tsx");

      const okOut = execFileSync(
        tsxBin,
        [cliEntry, proofPath, "--expected-key", bundle.publicKeyFingerprint, "--json"],
        { encoding: "utf8" }
      );
      const okJson = JSON.parse(okOut) as { valid: boolean; expectedKeyMatch: boolean };
      expect(okJson.valid).toBe(true);
      expect(okJson.expectedKeyMatch).toBe(true);

      let mismatchCode = 0;
      let mismatchOut = "";
      try {
        execFileSync(
          tsxBin,
          [cliEntry, proofPath, "--expected-key=DEADBEEF12345678", "--json"],
          { encoding: "utf8" }
        );
      } catch (err) {
        const execErr = err as { status?: number; stdout?: string };
        mismatchCode = execErr.status ?? 0;
        mismatchOut = String(execErr.stdout ?? "");
      }
      expect(mismatchCode).toBe(1);
      const mismatchJson = JSON.parse(mismatchOut) as { valid: boolean; expectedKeyMatch: boolean };
      expect(mismatchJson.valid).toBe(false);
      expect(mismatchJson.expectedKeyMatch).toBe(false);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("formats failure-path verifiedInMs to <=3 decimal places and safely handles malformed JSON objects", () => {
    const cryptoEngine = new FlightRecorderCrypto();
    const f0 = cryptoEngine.sealFrame({
      id: "run_fmt_f00",
      runId: "run_fmt",
      seq: 0,
      kind: "INGEST",
      actor: "Ingress",
      title: "Ingress",
      startedAt: "2026-12-01T10:00:00.000Z",
      durationMs: 0.2,
      replayedFromRunId: null,
      verdict: null,
      riskScore: 0,
      exposureUsd: 0,
      protectedUsd: 0,
      input: {},
      output: {},
      predicates: [],
      prevHash: "0".repeat(64),
    });
    const probe = cryptoEngine.runTamperProbe("run_fmt", [f0], 0);
    const decimals = String(probe.tamperedVerification.verifiedInMs).split(".")[1] ?? "";
    expect(decimals.length).toBeLessThanOrEqual(3);

    const malformed = verifyOfflineProofBundle({} as never);
    expect(malformed.valid).toBe(false);
    expect(malformed.errors.length).toBeGreaterThan(0);
  });
});
