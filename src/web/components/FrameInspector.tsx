import { useState } from "react";
import { AlertTriangle, CheckCircle2, Download, Fingerprint, GitBranch, ShieldAlert } from "lucide-react";
import type {
  ChainVerificationResult,
  DetentProofBundle,
  ExecutionFrame,
  PolicyConfig,
} from "../../shared/types.js";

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
                    {chainVerification.checkedFrames} frames · {chainVerification.verifiedInMs} ms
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
              <h3 className="section-heading">Why This Matters (EU AI Act Art. 12/14)</h3>
              <div className="crypto-card" style={{ fontSize: 12, color: "var(--ink-secondary)" }}>
                <div>
                  Every reasoning frame, policy predicate, and tool argument is canonicalized,
                  chained via <code>SHA-256(prev || body)</code>, and signed by a persistent{" "}
                  <code>Ed25519</code> key stored in SQLite WAL.
                </div>
                <div>
                  Clicking <strong>Inject Bit-Flip Tamper Probe</strong> mutates a single byte on an
                  isolated copy of frame <code>#{String(frame.seq).padStart(2, "0")}</code> to prove
                  sub-millisecond cryptographic detection without corrupting your ledger.
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
