import crypto from "node:crypto";
import type {
  ChainVerificationResult,
  DetentProofBundle,
  ExecutionFrame,
  ExecutionRun,
  FrameKind,
  GateVerdict,
  OfflineProofVerificationResult,
  PredicateCheck,
  TamperProbeResult,
} from "../../shared/types.js";

export const GENESIS_HASH =
  "0000000000000000000000000000000000000000000000000000000000000000";

export function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalize(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  const pairs: string[] = [];
  for (const key of keys) {
    const item = record[key];
    if (item === undefined) continue;
    pairs.push(`${JSON.stringify(key)}:${canonicalize(item)}`);
  }
  return `{${pairs.join(",")}}`;
}

export interface UnsealedFrameBody {
  id: string;
  runId: string;
  seq: number;
  kind: FrameKind;
  actor: string;
  title: string;
  startedAt: string;
  durationMs: number;
  replayedFromRunId: string | null;
  verdict: GateVerdict | null;
  riskScore: number;
  exposureUsd: number;
  protectedUsd: number;
  input: Record<string, unknown>;
  output: Record<string, unknown>;
  predicates: PredicateCheck[];
  prevHash: string;
}

export interface PersistedKeyPair {
  privateKeyPem: string;
  publicKeyPem: string;
  fingerprint: string;
}

export class FlightRecorderCrypto {
  private readonly privateKey: crypto.KeyObject;
  private readonly publicKey: crypto.KeyObject;
  public readonly publicKeyFingerprint: string;

  constructor(existing?: { privateKeyPem: string; publicKeyPem: string }) {
    if (existing) {
      this.privateKey = crypto.createPrivateKey(existing.privateKeyPem);
      this.publicKey = crypto.createPublicKey(existing.publicKeyPem);
    } else {
      const pair = crypto.generateKeyPairSync("ed25519");
      this.privateKey = pair.privateKey;
      this.publicKey = pair.publicKey;
    }
    const spkiDer = this.publicKey.export({ type: "spki", format: "der" });
    this.publicKeyFingerprint = crypto
      .createHash("sha256")
      .update(spkiDer)
      .digest("hex")
      .slice(0, 16)
      .toUpperCase();
  }

  public exportKeyPair(): PersistedKeyPair {
    return {
      privateKeyPem: this.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
      publicKeyPem: this.publicKey.export({ type: "spki", format: "pem" }).toString(),
      fingerprint: this.publicKeyFingerprint,
    };
  }

  public computeEntryHash(body: UnsealedFrameBody): string {
    const canonical = canonicalize({
      id: body.id,
      runId: body.runId,
      seq: body.seq,
      kind: body.kind,
      actor: body.actor,
      title: body.title,
      startedAt: body.startedAt,
      durationMs: body.durationMs,
      replayedFromRunId: body.replayedFromRunId,
      verdict: body.verdict,
      riskScore: body.riskScore,
      exposureUsd: body.exposureUsd,
      protectedUsd: body.protectedUsd,
      input: body.input,
      output: body.output,
      predicates: body.predicates,
      prevHash: body.prevHash,
    });
    return crypto
      .createHash("sha256")
      .update(`${body.prevHash}|${canonical}`)
      .digest("hex");
  }

  public sealFrame(body: UnsealedFrameBody): ExecutionFrame {
    const entryHash = this.computeEntryHash(body);
    const sigBuffer = crypto.sign(null, Buffer.from(entryHash, "utf8"), this.privateKey);
    return {
      ...body,
      entryHash,
      signature: sigBuffer.toString("base64url"),
    };
  }

  public verifyChain(frames: ExecutionFrame[]): ChainVerificationResult {
    const startNs = process.hrtime.bigint();
    const sorted = [...frames].sort((a, b) => a.seq - b.seq);
    let expectedPrev = GENESIS_HASH;

    for (let idx = 0; idx < sorted.length; idx++) {
      const frame = sorted[idx]!;
      if (frame.seq !== idx) {
        return {
          valid: false,
          checkedFrames: idx + 1,
          publicKeyFingerprint: this.publicKeyFingerprint,
          firstBrokenSeq: frame.seq,
          reason: `Sequence gap detected: expected seq ${idx}, found ${frame.seq}`,
          verifiedInMs: Number(process.hrtime.bigint() - startNs) / 1e6,
        };
      }
      if (frame.prevHash !== expectedPrev) {
        return {
          valid: false,
          checkedFrames: idx + 1,
          publicKeyFingerprint: this.publicKeyFingerprint,
          firstBrokenSeq: frame.seq,
          reason: `Broken hash link at frame #${frame.seq}: prevHash mismatch`,
          verifiedInMs: Number(process.hrtime.bigint() - startNs) / 1e6,
        };
      }

      const recomputed = this.computeEntryHash(frame);
      if (recomputed !== frame.entryHash) {
        return {
          valid: false,
          checkedFrames: idx + 1,
          publicKeyFingerprint: this.publicKeyFingerprint,
          firstBrokenSeq: frame.seq,
          reason: `Payload digest mismatch at frame #${frame.seq}: expected ${frame.entryHash.slice(0, 12)}, computed ${recomputed.slice(0, 12)}`,
          verifiedInMs: Number(process.hrtime.bigint() - startNs) / 1e6,
        };
      }

      const sigValid = crypto.verify(
        null,
        Buffer.from(frame.entryHash, "utf8"),
        this.publicKey,
        Buffer.from(frame.signature, "base64url")
      );
      if (!sigValid) {
        return {
          valid: false,
          checkedFrames: idx + 1,
          publicKeyFingerprint: this.publicKeyFingerprint,
          firstBrokenSeq: frame.seq,
          reason: `Ed25519 signature verification failed at frame #${frame.seq}`,
          verifiedInMs: Number(process.hrtime.bigint() - startNs) / 1e6,
        };
      }

      expectedPrev = frame.entryHash;
    }

    return {
      valid: true,
      checkedFrames: sorted.length,
      publicKeyFingerprint: this.publicKeyFingerprint,
      firstBrokenSeq: null,
      reason: null,
      verifiedInMs: Number((Number(process.hrtime.bigint() - startNs) / 1e6).toFixed(3)),
    };
  }

  /**
   * Executes a non-destructive tamper probe on an isolated deep copy of frames,
   * demonstrating cryptographic detection of a single altered ledger field.
   */
  public runTamperProbe(runId: string, frames: ExecutionFrame[], targetSeq?: number): TamperProbeResult {
    const sorted = [...frames].sort((a, b) => a.seq - b.seq);
    if (sorted.length === 0) {
      throw new Error("Cannot run tamper probe on an empty frame chain");
    }
    const chosenSeq =
      targetSeq !== undefined && targetSeq >= 0 && targetSeq < sorted.length
        ? targetSeq
        : Math.min(2, sorted.length - 1);

    const originalVerification = this.verifyChain(sorted);
    const clone: ExecutionFrame[] = structuredClone(sorted);
    const target = clone[chosenSeq]!;

    let mutatedField = "verdict";
    let originalSnippet = String(target.verdict ?? "null");
    let tamperedSnippet = "ALLOW";

    if (target.verdict === "DENY_TRIP" || target.verdict === "HOLD_HITL") {
      target.verdict = "ALLOW";
      target.protectedUsd = 0;
      mutatedField = "verdict + protectedUsd";
      originalSnippet = `${originalSnippet} (protectedUsd=${sorted[chosenSeq]!.protectedUsd})`;
      tamperedSnippet = "ALLOW (protectedUsd=0)";
    } else if (target.exposureUsd > 0) {
      mutatedField = "exposureUsd";
      originalSnippet = `$${target.exposureUsd}`;
      target.exposureUsd = Number((target.exposureUsd + 0.01).toFixed(2));
      tamperedSnippet = `$${target.exposureUsd} (+$0.01 bit-flip)`;
    } else {
      mutatedField = "output.auditDigest";
      originalSnippet = JSON.stringify(target.output).slice(0, 72);
      target.output = { ...target.output, tamperedFlag: "FORGED_RECEIPT" };
      tamperedSnippet = JSON.stringify(target.output).slice(0, 72);
    }

    const tamperedVerification = this.verifyChain(clone);

    return {
      runId,
      targetSeq: chosenSeq,
      mutatedField,
      originalSnippet,
      tamperedSnippet,
      originalVerification,
      tamperedVerification,
    };
  }

  /**
   * Exports a completely self-contained, offline-verifiable `.detent-proof.json`
   * cryptographic proof bundle with embedded Ed25519 public key and top-level SHA-256 digest.
   */
  public exportProofBundle(
    run: ExecutionRun,
    frames: ExecutionFrame[]
  ): DetentProofBundle {
    const sortedFrames = [...frames].sort((a, b) => a.seq - b.seq);
    const publicKeyPem = this.publicKey
      .export({ type: "spki", format: "pem" })
      .toString();
    const exportedAt = new Date().toISOString();
    const corePayload = {
      schemaVersion: "detent.proof.v1" as const,
      publicKeyPem,
      publicKeyFingerprint: this.publicKeyFingerprint,
      run,
      frames: sortedFrames,
    };
    const bundleDigestSha256 = crypto
      .createHash("sha256")
      .update(canonicalize(corePayload))
      .digest("hex");

    return {
      ...corePayload,
      exportedAt,
      bundleDigestSha256,
    };
  }
}

export function computeFrameEntryHash(body: UnsealedFrameBody): string {
  const canonical = canonicalize({
    id: body.id,
    runId: body.runId,
    seq: body.seq,
    kind: body.kind,
    actor: body.actor,
    title: body.title,
    startedAt: body.startedAt,
    durationMs: body.durationMs,
    replayedFromRunId: body.replayedFromRunId,
    verdict: body.verdict,
    riskScore: body.riskScore,
    exposureUsd: body.exposureUsd,
    protectedUsd: body.protectedUsd,
    input: body.input,
    output: body.output,
    predicates: body.predicates,
    prevHash: body.prevHash,
  });
  return crypto
    .createHash("sha256")
    .update(`${body.prevHash}|${canonical}`)
    .digest("hex");
}

/**
 * Pure offline cryptographic verifier for `.detent-proof.json` bundles.
 * Requires zero database, zero running server, and zero network calls.
 */
export function verifyOfflineProofBundle(
  bundle: DetentProofBundle
): OfflineProofVerificationResult {
  const startNs = process.hrtime.bigint();
  const errors: string[] = [];

  if (bundle.schemaVersion !== "detent.proof.v1") {
    errors.push(`Unsupported proof schemaVersion: ${String(bundle.schemaVersion)}`);
  }

  let publicKey: crypto.KeyObject | null = null;
  let computedFingerprint = "INVALID_KEY";
  try {
    publicKey = crypto.createPublicKey(bundle.publicKeyPem);
    const spkiDer = publicKey.export({ type: "spki", format: "der" });
    computedFingerprint = crypto
      .createHash("sha256")
      .update(spkiDer)
      .digest("hex")
      .slice(0, 16)
      .toUpperCase();
  } catch (err) {
    errors.push(
      `Failed to parse embedded Ed25519 publicKeyPem: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  const fingerprintMatch =
    publicKey !== null && computedFingerprint === bundle.publicKeyFingerprint;
  if (!fingerprintMatch) {
    errors.push(
      `Public key fingerprint mismatch: bundle claims ${bundle.publicKeyFingerprint}, key hashes to ${computedFingerprint}`
    );
  }

  const sortedFrames = [...(bundle.frames ?? [])].sort((a, b) => a.seq - b.seq);

  const expectedBundleDigest = crypto
    .createHash("sha256")
    .update(
      canonicalize({
        schemaVersion: bundle.schemaVersion,
        publicKeyPem: bundle.publicKeyPem,
        publicKeyFingerprint: bundle.publicKeyFingerprint,
        run: bundle.run,
        frames: sortedFrames,
      })
    )
    .digest("hex");

  const bundleDigestMatch = expectedBundleDigest === bundle.bundleDigestSha256;
  if (!bundleDigestMatch) {
    errors.push(
      `Top-level bundleDigestSha256 mismatch: expected ${bundle.bundleDigestSha256?.slice(0, 12)}, computed ${expectedBundleDigest.slice(0, 12)}`
    );
  }

  let expectedPrev = GENESIS_HASH;
  let firstBrokenSeq: number | null = null;
  let chainReason: string | null = null;
  let checkedFrames = 0;

  for (let idx = 0; idx < sortedFrames.length; idx++) {
    const frame = sortedFrames[idx]!;
    checkedFrames = idx + 1;

    if (frame.seq !== idx) {
      firstBrokenSeq = frame.seq;
      chainReason = `Sequence gap detected: expected seq ${idx}, found ${frame.seq}`;
      break;
    }
    if (frame.prevHash !== expectedPrev) {
      firstBrokenSeq = frame.seq;
      chainReason = `Broken hash link at frame #${frame.seq}: prevHash mismatch`;
      break;
    }

    const recomputed = computeFrameEntryHash(frame);
    if (recomputed !== frame.entryHash) {
      firstBrokenSeq = frame.seq;
      chainReason = `Payload digest mismatch at frame #${frame.seq}: expected ${frame.entryHash.slice(0, 12)}, computed ${recomputed.slice(0, 12)}`;
      break;
    }

    if (publicKey) {
      const sigOk = crypto.verify(
        null,
        Buffer.from(frame.entryHash, "utf8"),
        publicKey,
        Buffer.from(frame.signature, "base64url")
      );
      if (!sigOk) {
        firstBrokenSeq = frame.seq;
        chainReason = `Ed25519 signature verification failed at frame #${frame.seq}`;
        break;
      }
    }

    expectedPrev = frame.entryHash;
  }

  const chainValid = publicKey !== null && firstBrokenSeq === null && sortedFrames.length > 0;
  if (!chainValid && chainReason) {
    errors.push(chainReason);
  } else if (sortedFrames.length === 0) {
    errors.push("Proof bundle contains zero frames");
  }

  const lastFrame = sortedFrames[sortedFrames.length - 1];
  const headHashMatch =
    lastFrame !== undefined &&
    bundle.run?.chainHeadHash === lastFrame.entryHash &&
    bundle.run?.frameCount === sortedFrames.length;

  if (!headHashMatch) {
    errors.push(
      `Run header chainHeadHash/frameCount does not match terminal frame (${lastFrame?.entryHash?.slice(0, 12) ?? "none"})`
    );
  }

  const verifiedInMs = Number((Number(process.hrtime.bigint() - startNs) / 1e6).toFixed(3));
  const chainVerification: ChainVerificationResult = {
    valid: chainValid,
    checkedFrames,
    publicKeyFingerprint: computedFingerprint,
    firstBrokenSeq,
    reason: chainReason,
    verifiedInMs,
  };

  return {
    valid: errors.length === 0 && chainValid && fingerprintMatch && bundleDigestMatch && headHashMatch,
    schemaVersion: String(bundle.schemaVersion ?? "unknown"),
    runId: String(bundle.run?.id ?? "unknown"),
    checkedFrames,
    publicKeyFingerprint: computedFingerprint,
    fingerprintMatch,
    bundleDigestMatch,
    headHashMatch,
    chainVerification,
    errors,
    verifiedInMs,
  };
}
