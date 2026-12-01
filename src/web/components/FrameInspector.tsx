import { useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  FileCheck2,
  Fingerprint,
  GitBranch,
  ShieldAlert,
  Upload,
} from "lucide-react";
import type {
  ChainVerificationResult,
  DetentProofBundle,
  ExecutionFrame,
  OfflineProofVerificationResult,
  PolicyConfig,
} from "../../shared/types.js";
import { detentApi } from "../api/client.js";

interface FrameInspectorProps {
  frame: ExecutionFrame;
  chainVerification: ChainVerificationResult;
  livePolicy: PolicyConfig | null;
  lastExportedProof: DetentProofBundle | null;
  busy: boolean;
  onForkFromFrame: (seq: number) => void;
  onVerifyChain: () => void;
  onRunTamperProbe: (seq: number) => void;
  onExportProof: () => void;
}

export function FrameInspector({
  frame,
  chainVerification,
  livePolicy,
  lastExportedProof,
  busy,
  onForkFromFrame,
  onVerifyChain,
  onRunTamperProbe,
  onExportProof,
}: FrameInspectorProps) {
  const [payloadTab, setPayloadTab] = useState<"output" | "input">("output");
  const [proofJsonText, setProofJsonText] = useState("");
  const [pinnedKey, setPinnedKey] = useState("");
  const [draggingFile, setDraggingFile] = useState(false);
  const [verifyingProof, setVerifyingProof] = useState(false);
  const [proofParseError, setProofParseError] = useState<string | null>(null);
  const [proofResult, setProofResult] = useState<OfflineProofVerificationResult | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const runProofVerification = async (rawText: string, expectedKey?: string) => {
    const trimmed = rawText.trim();
    if (!trimmed) {
      setProofParseError("Drop a .detent-proof.json file or paste JSON to verify.");
      setProofResult(null);
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      setProofParseError(
        `Invalid JSON syntax: ${err instanceof Error ? err.message : String(err)}`
      );
      setProofResult(null);
      return;
    }
    setProofParseError(null);
    setVerifyingProof(true);
    try {
      const res = await detentApi.verifyProofBundle(parsed, expectedKey);
      setProofResult(res);
    } catch (err) {
      setProofParseError(err instanceof Error ? err.message : "Verification request failed");
    } finally {
      setVerifyingProof(false);
    }
  };

  const handleProofFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = () => {
      const text = typeof reader.result === "string" ? reader.result : "";
      setProofJsonText(text);
      void runProofVerification(text, pinnedKey);
    };
    reader.readAsText(file);
  };

  const handleLoadActiveProof = async () => {
    setVerifyingProof(true);
    setProofParseError(null);
    try {
      const bundle = await detentApi.exportProofBundle(frame.runId);
      const formatted = JSON.stringify(bundle, null, 2);
      setProofJsonText(formatted);
      const res = await detentApi.verifyProofBundle(bundle, pinnedKey);
      setProofResult(res);
    } catch (err) {
      setProofParseError(err instanceof Error ? err.message : "Failed to load run proof");
    } finally {
      setVerifyingProof(false);
    }
  };

  return (
    <section className="panel" aria-label="Forensic Frame Inspector">
      <div className="panel-header">
        <div className="panel-title-group">
          <Fingerprint size={14} />
          <span className="panel-kicker">
            Forensic Frame Inspector · #{String(frame.seq).padStart(2, "0")} [{frame.kind}]
          </span>
          <span className="badge badge-neutral mono">{frame.actor}</span>
          {frame.replayedFromRunId && (
            <span className="badge badge-fork mono">
              REUSED RECEIPT ← {frame.replayedFromRunId}
            </span>
          )}
        </div>

        <div className="scenario-buttons">
          <button
            type="button"
            className="btn btn-fork"
            disabled={busy || !livePolicy}
            onClick={() => onForkFromFrame(frame.seq)}
            title="Replays prefix frames 0..N-1 from sealed receipts and re-evaluates from this frame onward using your right-panel Policy Detent Rack settings."
          >
            <GitBranch size={12} />
            <span>Fork &amp; Replay from #{String(frame.seq).padStart(2, "0")} w/ Live Policy</span>
          </button>
        </div>
      </div>

      <div className="panel-body">
        <div className="inspector-grid">
          {/* Left: AST Policy Predicate Truth Table & Payloads */}
          <div style={{ display: "flex", flexDirection: "column", gap: 12, minWidth: 0 }}>
            <div>
              <h3 className="section-heading">
                {frame.predicates.length > 0
                  ? `Deterministic Policy AST Truth Table (${frame.predicates.length} Predicates)`
                  : `Frame Execution Telemetry · ${frame.title}`}
              </h3>

              {frame.predicates.length > 0 ? (
                <div style={{ overflowX: "auto", border: "1px solid var(--border-structural)", borderRadius: 3 }}>
                  <table className="predicate-table">
                    <thead>
                      <tr>
                        <th>Status</th>
                        <th>Predicate &amp; AST Expression</th>
                        <th>Measured vs Cap</th>
                      </tr>
                    </thead>
                    <tbody>
                      {frame.predicates.map((p) => (
                        <tr key={p.id}>
                          <td style={{ width: 68 }}>
                            <span
                              className={`badge ${
                                p.passed
                                  ? "badge-allow"
                                  : p.severity === "critical"
                                    ? "badge-deny"
                                    : "badge-hold"
                              }`}
                            >
                              {p.passed ? "PASS" : "FAIL"}
                            </span>
                          </td>
                          <td>
                            <strong style={{ fontSize: 12 }}>{p.label}</strong>
                            <code className="predicate-expr">{p.expression}</code>
                            <div style={{ fontSize: 11, color: "var(--ink-secondary)", marginTop: 3 }}>
                              {p.detail}
                            </div>
                          </td>
                          <td
                            className="mono"
                            style={{ fontSize: 11, maxWidth: 220, overflowWrap: "anywhere" }}
                          >
                            <div>{p.measuredValue}</div>
                            <div style={{ color: "var(--ink-muted)" }}>cap: {p.thresholdValue}</div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="crypto-card">
                  <div className="hash-row">
                    <span className="hash-key">TITLE</span>
                    <span className="hash-val">{frame.title}</span>
                  </div>
                  <div className="hash-row">
                    <span className="hash-key">DURATION / RISK</span>
                    <span className="hash-val">
                      {frame.durationMs.toFixed(3)} ms · Risk {frame.riskScore}/100
                    </span>
                  </div>
                  <div className="hash-row">
                    <span className="hash-key">EXPOSURE / PROTECTED</span>
                    <span className="hash-val">
                      ${frame.exposureUsd.toLocaleString()} / ${frame.protectedUsd.toLocaleString()}
                    </span>
                  </div>
                </div>
              )}
            </div>

            <div>
              <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", marginBottom: 6 }}>
                <h3 className="section-heading" style={{ margin: 0 }}>
                  Structured Frame Payload
                </h3>
                <div className="scenario-buttons">
                  <button
                    type="button"
                    className={`btn btn-sm ${payloadTab === "output" ? "btn-active" : ""}`}
                    onClick={() => setPayloadTab("output")}
                  >
                    Output JSON
                  </button>
                  <button
                    type="button"
                    className={`btn btn-sm ${payloadTab === "input" ? "btn-active" : ""}`}
                    onClick={() => setPayloadTab("input")}
                  >
                    Input JSON
                  </button>
                </div>
              </div>
              <pre className="json-viewer">
                {JSON.stringify(payloadTab === "output" ? frame.output : frame.input, null, 2)}
              </pre>
            </div>
          </div>

          {/* Right: Cryptographic Flight Recorder Proof */}
          <div style={{ display: "flex", flexDirection: "column", gap: 12, minWidth: 0 }}>
            <div>
              <h3 className="section-heading">Cryptographic Flight Recorder Seal</h3>
              <div className="crypto-card">
                <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 8 }}>
                  <span
                    className={`badge ${chainVerification.valid ? "badge-allow" : "badge-deny"}`}
                  >
                    {chainVerification.valid ? (
                      <>
                        <CheckCircle2 size={11} /> SHA-256 + Ed25519 VERIFIED
                      </>
                    ) : (
                      <>
                        <AlertTriangle size={11} /> CHAIN BROKEN @ #{chainVerification.firstBrokenSeq}
                      </>
                    )}
                  </span>
                  <span className="mono" style={{ fontSize: 10.5, color: "var(--ink-muted)" }}>
                    {chainVerification.checkedFrames} frames · {chainVerification.verifiedInMs.toFixed(3)} ms
                  </span>
                </div>

                <div className="hash-row">
                  <span className="hash-key">PREV_HASH</span>
                  <span className="hash-val" title={frame.prevHash}>
                    {frame.prevHash}
                  </span>
                </div>
                <div className="hash-row">
                  <span className="hash-key">ENTRY_HASH</span>
                  <span className="hash-val" title={frame.entryHash}>
                    {frame.entryHash}
                  </span>
                </div>
                <div className="hash-row">
                  <span className="hash-key">ED25519_SIG</span>
                  <span className="hash-val" title={frame.signature}>
                    {frame.signature}
                  </span>
                </div>
                <div className="hash-row">
                  <span className="hash-key">SIGNER_KEY</span>
                  <span className="hash-val">{chainVerification.publicKeyFingerprint}</span>
                </div>
                <div className="hash-row">
                  <span className="hash-key">TIMESTAMP</span>
                  <span className="hash-val">{frame.startedAt}</span>
                </div>

                <div className="scenario-buttons" style={{ marginTop: 6 }}>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy}
                    onClick={onVerifyChain}
                  >
                    <CheckCircle2 size={11} />
                    <span>Re-Verify Full Chain</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy}
                    onClick={onExportProof}
                  >
                    <Download size={11} />
                    <span>Export .detent-proof.json</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={busy}
                    onClick={() => onRunTamperProbe(frame.seq)}
                  >
                    <ShieldAlert size={11} />
                    <span>Inject Bit-Flip Tamper Probe</span>
                  </button>
                </div>

                {lastExportedProof && lastExportedProof.run.id === frame.runId && (
                  <div
                    style={{
                      marginTop: 6,
                      padding: "7px 9px",
                      background: "var(--tint-allow)",
                      border: "1px solid color-mix(in oklab, var(--status-allow) 35%, transparent)",
                      borderRadius: 3,
                      fontSize: 11,
                    }}
                  >
                    <div className="mono" style={{ fontWeight: 700, color: "var(--status-allow)" }}>
                      PROOF EXPORTED · SHA-256 {lastExportedProof.bundleDigestSha256.slice(0, 16)}…
                    </div>
                    <div className="mono" style={{ fontSize: 10.5, color: "var(--ink-primary)", marginTop: 3 }}>
                      Offline CLI: <code>npm run verify-proof -- {frame.runId}.detent-proof.json</code>
                    </div>
                  </div>
                )}
              </div>
            </div>

            <div>
              <h3 className="section-heading">
                Offline .detent-proof.json Drag-and-Drop Verifier
              </h3>
              <div className="crypto-card" style={{ gap: 8 }}>
                <div
                  className={`proof-dropzone ${draggingFile ? "dragging" : ""}`}
                  onDragOver={(e) => {
                    e.preventDefault();
                    setDraggingFile(true);
                  }}
                  onDragLeave={() => setDraggingFile(false)}
                  onDrop={(e) => {
                    e.preventDefault();
                    setDraggingFile(false);
                    const file = e.dataTransfer.files?.[0];
                    if (file) handleProofFile(file);
                  }}
                  onClick={() => fileInputRef.current?.click()}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.preventDefault();
                      fileInputRef.current?.click();
                    }
                  }}
                >
                  <Upload size={13} />
                  <span>
                    Drop <code>.detent-proof.json</code> here or click to pick file (edit 1 byte to test Ed25519 forgery rejection)
                  </span>
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept=".json,application/json"
                    style={{ display: "none" }}
                    onChange={(e) => {
                      const file = e.target.files?.[0];
                      if (file) handleProofFile(file);
                      e.target.value = "";
                    }}
                  />
                </div>

                <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                  <input
                    type="text"
                    className="text-input"
                    style={{ flex: 1, minWidth: 160, fontSize: 11, padding: "5px 8px" }}
                    value={pinnedKey}
                    onChange={(e) => setPinnedKey(e.target.value)}
                    placeholder={`Optional --expected-key pin (e.g. ${chainVerification.publicKeyFingerprint})`}
                    aria-label="Expected Signer Key Fingerprint"
                  />
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={busy || verifyingProof}
                    onClick={() => void handleLoadActiveProof()}
                  >
                    <FileCheck2 size={11} />
                    <span>Load Current Proof</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    disabled={busy || verifyingProof || !proofJsonText.trim()}
                    onClick={() => void runProofVerification(proofJsonText, pinnedKey)}
                  >
                    <span>{verifyingProof ? "Verifying..." : "Verify Bundle"}</span>
                  </button>
                  {(proofJsonText || proofResult || proofParseError) && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => {
                        setProofJsonText("");
                        setProofResult(null);
                        setProofParseError(null);
                      }}
                    >
                      Clear
                    </button>
                  )}
                </div>

                <textarea
                  className="text-area"
                  style={{ minHeight: 74, fontSize: 10.5, padding: "6px 8px" }}
                  value={proofJsonText}
                  onChange={(e) => setProofJsonText(e.target.value)}
                  placeholder='Paste or load .detent-proof.json here — try changing "protectedUsd" or any frame field and click Verify Bundle.'
                  aria-label="Offline Proof Bundle JSON"
                />

                {proofParseError && (
                  <div className="mono" style={{ fontSize: 11, color: "var(--status-deny)" }}>
                    {proofParseError}
                  </div>
                )}

                {proofResult && (
                  <div
                    style={{
                      padding: "8px 10px",
                      borderRadius: 3,
                      border: `1px solid ${
                        proofResult.valid ? "var(--status-allow)" : "var(--status-deny)"
                      }`,
                      background: proofResult.valid ? "var(--tint-allow)" : "var(--tint-deny)",
                      display: "flex",
                      flexDirection: "column",
                      gap: 5,
                    }}
                  >
                    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                      <span className={`badge ${proofResult.valid ? "badge-allow" : "badge-deny"}`}>
                        {proofResult.valid
                          ? "PASS // CRYPTOGRAPHICALLY VALID"
                          : "FAIL // TAMPERING OR FORGERY DETECTED"}
                      </span>
                      <span className="mono" style={{ fontSize: 10.5, color: "var(--ink-secondary)" }}>
                        {proofResult.checkedFrames}f · {proofResult.verifiedInMs.toFixed(3)} ms
                      </span>
                    </div>
                    <div className="proof-check-grid mono">
                      <span>SHA-256: <strong>{proofResult.bundleDigestMatch ? "MATCH" : "MISMATCH"}</strong></span>
                      <span>Ed25519 Seal: <strong>{proofResult.bundleSignatureValid ? "VALID" : "INVALID"}</strong></span>
                      <span>RunId Bind: <strong>{proofResult.runIdConsistencyMatch ? "MATCH" : "MISMATCH"}</strong></span>
                      <span>Chain Head: <strong>{proofResult.headHashMatch ? "MATCH" : "MISMATCH"}</strong></span>
                    </div>
                    {proofResult.errors.length > 0 && (
                      <div className="mono" style={{ fontSize: 10.5, color: "var(--status-deny)" }}>
                        {proofResult.errors.map((err, idx) => (
                          <div key={idx}>• {err}</div>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
