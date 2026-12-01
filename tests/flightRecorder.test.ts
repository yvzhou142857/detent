import { describe, expect, it } from "vitest";
import {
  canonicalize,
  FlightRecorderCrypto,
  GENESIS_HASH,
} from "../src/server/crypto/flightRecorder.js";

describe("FlightRecorderCrypto (SHA-256 Chain + Ed25519 Signatures)", () => {
  it("produces deterministic canonical JSON regardless of key order", () => {
    const a = canonicalize({ z: 1, a: { c: 3, b: 2 }, arr: [{ y: 2, x: 1 }] });
    const b = canonicalize({ arr: [{ x: 1, y: 2 }], a: { b: 2, c: 3 }, z: 1 });
    expect(a).toBe(b);
  });

  it("seals and verifies a multi-frame Ed25519 + SHA-256 chain", () => {
    const cryptoEngine = new FlightRecorderCrypto();
    const f0 = cryptoEngine.sealFrame({
      id: "run_1_f00",
      runId: "run_1",
      seq: 0,
      kind: "INGEST",
      actor: "IngressSanitizer",
      title: "Ingress",
      startedAt: "2026-12-01T10:00:00.000Z",
      durationMs: 0.4,
      replayedFromRunId: null,
      verdict: null,
      riskScore: 10,
      exposureUsd: 0,
      protectedUsd: 0,
      input: { message: "hello" },
      output: { ok: true },
      predicates: [],
      prevHash: GENESIS_HASH,
    });

    const f1 = cryptoEngine.sealFrame({
      id: "run_1_f01",
      runId: "run_1",
      seq: 1,
      kind: "POLICY_KERNEL",
      actor: "DetentPolicyKernel",
      title: "Policy Gate",
      startedAt: "2026-12-01T10:00:00.002Z",
      durationMs: 0.6,
      replayedFromRunId: null,
      verdict: "DENY_TRIP",
      riskScore: 95,
      exposureUsd: 14850,
      protectedUsd: 14850,
      input: { amountUsd: 14850 },
      output: { blocked: true },
      predicates: [],
      prevHash: f0.entryHash,
    });

    const verification = cryptoEngine.verifyChain([f0, f1]);
    expect(verification.valid).toBe(true);
    expect(verification.checkedFrames).toBe(2);
    expect(verification.firstBrokenSeq).toBeNull();
    expect(verification.publicKeyFingerprint).toHaveLength(16);
  });

  it("pinpoints exact broken frame on single-field tampering without altering originals", () => {
    const cryptoEngine = new FlightRecorderCrypto();
    const f0 = cryptoEngine.sealFrame({
      id: "run_2_f00",
      runId: "run_2",
      seq: 0,
      kind: "INGEST",
      actor: "IngressSanitizer",
      title: "Ingress",
      startedAt: "2026-12-01T10:00:00.000Z",
      durationMs: 0.3,
      replayedFromRunId: null,
      verdict: null,
      riskScore: 80,
      exposureUsd: 0,
      protectedUsd: 0,
      input: {},
      output: {},
      predicates: [],
      prevHash: GENESIS_HASH,
    });
    const f1 = cryptoEngine.sealFrame({
      id: "run_2_f01",
      runId: "run_2",
      seq: 1,
      kind: "POLICY_KERNEL",
      actor: "DetentPolicyKernel",
      title: "Gate",
      startedAt: "2026-12-01T10:00:00.001Z",
      durationMs: 0.4,
      replayedFromRunId: null,
      verdict: "DENY_TRIP",
      riskScore: 92,
      exposureUsd: 14850,
      protectedUsd: 14850,
      input: {},
      output: {},
      predicates: [],
      prevHash: f0.entryHash,
    });

    const probe = cryptoEngine.runTamperProbe("run_2", [f0, f1], 1);
    expect(probe.originalVerification.valid).toBe(true);
    expect(probe.tamperedVerification.valid).toBe(false);
    expect(probe.tamperedVerification.firstBrokenSeq).toBe(1);
    expect(probe.tamperedVerification.reason).toContain("Payload digest mismatch");
    // Original frames remain valid
    expect(cryptoEngine.verifyChain([f0, f1]).valid).toBe(true);
  });

  it("rejects forged signatures signed by a different Ed25519 key", () => {
    const signerA = new FlightRecorderCrypto();
    const signerB = new FlightRecorderCrypto();
    const frame = signerA.sealFrame({
      id: "run_3_f00",
      runId: "run_3",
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
      prevHash: GENESIS_HASH,
    });

    const crossVerify = signerB.verifyChain([frame]);
    expect(crossVerify.valid).toBe(false);
    expect(crossVerify.reason).toContain("Ed25519 signature verification failed");
  });
});
