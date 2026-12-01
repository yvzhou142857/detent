import fs from "node:fs";
import path from "node:path";
import type { DetentProofBundle } from "../../shared/types.js";
import { verifyOfflineProofBundle } from "../crypto/flightRecorder.js";

function parseArgs(argv: string[]): {
  fileArg: string | null;
  jsonOutput: boolean;
  expectedKey?: string;
} {
  let fileArg: string | null = null;
  let jsonOutput = false;
  let expectedKey: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--json") {
      jsonOutput = true;
    } else if (arg === "--expected-key") {
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        console.error("[DETENT VERIFY] Missing fingerprint value for --expected-key");
        process.exit(2);
      }
      expectedKey = next;
      i += 1;
    } else if (arg.startsWith("--expected-key=")) {
      const val = arg.slice("--expected-key=".length).trim();
      if (!val) {
        console.error("[DETENT VERIFY] Empty fingerprint value for --expected-key=");
        process.exit(2);
      }
      expectedKey = val;
    } else if (!arg.startsWith("--") && !fileArg) {
      fileArg = arg;
    }
  }

  return { fileArg, jsonOutput, expectedKey };
}

function main(): void {
  const { fileArg, jsonOutput, expectedKey } = parseArgs(process.argv.slice(2));

  if (!fileArg) {
    console.error(
      "Usage: npm run verify-proof -- <path/to/run.detent-proof.json> [--expected-key <FINGERPRINT>] [--json]"
    );
    process.exit(2);
  }

  const resolved = path.resolve(process.cwd(), fileArg);
  if (!fs.existsSync(resolved)) {
    console.error(`[DETENT VERIFY] File not found: ${resolved}`);
    process.exit(2);
  }

  let parsed: DetentProofBundle;
  try {
    parsed = JSON.parse(fs.readFileSync(resolved, "utf8")) as DetentProofBundle;
  } catch (err) {
    console.error(
      `[DETENT VERIFY] Invalid JSON proof file: ${err instanceof Error ? err.message : String(err)}`
    );
    process.exit(1);
  }

  const result = verifyOfflineProofBundle(parsed, {
    expectedKeyFingerprint: expectedKey,
  });

  if (jsonOutput) {
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  const statusTag = result.valid
    ? "PASS // CRYPTOGRAPHICALLY VALID"
    : "FAIL // TAMPERING OR FORGERY DETECTED";
  console.log("=================================================================");
  console.log(` DETENT OFFLINE PROOF VERIFIER (${result.schemaVersion})`);
  console.log("=================================================================");
  console.log(` Status           : ${statusTag}`);
  console.log(` Proof File       : ${path.basename(resolved)}`);
  console.log(` Run ID           : ${result.runId}`);
  console.log(` Signer Key       : Ed25519 ${result.publicKeyFingerprint}`);
  console.log(` Frames Verified  : ${result.checkedFrames} (${result.verifiedInMs.toFixed(3)} ms offline)`);
  console.log(` Bundle SHA-256   : ${result.bundleDigestMatch ? "MATCH" : "MISMATCH"}`);
  console.log(` Bundle Ed25519   : ${result.bundleSignatureValid ? "VALID" : "INVALID"}`);
  console.log(` Key Fingerprint  : ${result.fingerprintMatch ? "MATCH" : "MISMATCH"}`);
  if (result.expectedKeyMatch !== null) {
    console.log(
      ` Pinned Key Check : ${result.expectedKeyMatch ? "MATCH" : "MISMATCH"} (${expectedKey?.toUpperCase()})`
    );
  }
  console.log(` Frame RunId Bind : ${result.runIdConsistencyMatch ? "MATCH" : "MISMATCH"}`);
  console.log(` Chain Head Hash  : ${result.headHashMatch ? "MATCH" : "MISMATCH"}`);
  if (result.errors.length > 0) {
    console.log("-----------------------------------------------------------------");
    console.log(" Violations:");
    for (const e of result.errors) {
      console.log(`   - ${e}`);
    }
  }
  console.log("=================================================================");
  process.exit(result.valid ? 0 : 1);
}

main();
