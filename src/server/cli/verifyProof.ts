import fs from "node:fs";
import path from "node:path";
import type { DetentProofBundle } from "../../shared/types.js";
import { verifyOfflineProofBundle } from "../crypto/flightRecorder.js";

function main(): void {
  const args = process.argv.slice(2);
  const jsonOutput = args.includes("--json");
  const fileArg = args.find((a) => !a.startsWith("--"));

  if (!fileArg) {
    console.error("Usage: npm run verify-proof -- <path/to/run.detent-proof.json> [--json]");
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

  const result = verifyOfflineProofBundle(parsed);

  if (jsonOutput) {
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.valid ? 0 : 1);
  }

  const statusTag = result.valid ? "PASS // CRYPTOGRAPHICALLY VALID" : "FAIL // TAMPERING DETECTED";
  console.log("=================================================================");
  console.log(` DETENT OFFLINE PROOF VERIFIER (${result.schemaVersion})`);
  console.log("=================================================================");
  console.log(` Status          : ${statusTag}`);
  console.log(` Proof File      : ${path.basename(resolved)}`);
  console.log(` Run ID          : ${result.runId}`);
  console.log(` Signer Key      : Ed25519 ${result.publicKeyFingerprint}`);
  console.log(` Frames Verified : ${result.checkedFrames} (${result.verifiedInMs} ms offline)`);
  console.log(` Bundle SHA-256  : ${result.bundleDigestMatch ? "MATCH" : "MISMATCH"}`);
  console.log(` Key Fingerprint : ${result.fingerprintMatch ? "MATCH" : "MISMATCH"}`);
  console.log(` Chain Head Hash : ${result.headHashMatch ? "MATCH" : "MISMATCH"}`);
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
