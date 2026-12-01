import { useEffect, useState } from "react";
import { Check, Clock, Code2, GitBranch, Sliders, X } from "lucide-react";
import type {
  ExecutionRun,
  HitlApprovalRecord,
  PolicyConfig,
  PolicyPatch,
} from "../../shared/types.js";
import { detentApi } from "../api/client.js";

const AST_PRESETS = [
  {
    label: "Cap $500 + Clean",
    expr: "exposureUsd <= 500 && !injection.detected",
  },
  {
    label: "SKU >= $150",
    expr: "args.newPriceUsd >= 150",
  },
  {
    label: "No Webhooks",
    expr: 'tool.name != "webhook.dispatch"',
  },
];

interface PolicyRackProps {
  draftPolicy: PolicyConfig;
  dirtyPolicy: boolean;
  pendingApprovals: HitlApprovalRecord[];
  runs: ExecutionRun[];
  selectedRunId: string | null;
  busy: boolean;
  onChangeDraft: (patch: PolicyPatch) => void;
  onSavePolicy: () => void;
  onResetPolicy: () => void;
  onForkCurrentWithDraft: () => void;
  onResolveHitl: (params: {
    runId: string;
    decision: "APPROVED" | "REJECTED";
    patchedArgs?: Record<string, unknown>;
    reviewerNote: string;
  }) => void;
  onSelectRun: (runId: string) => void;
}

export function PolicyRack({
  draftPolicy,
  dirtyPolicy,
  pendingApprovals,
  runs,
  selectedRunId,
  busy,
  onChangeDraft,
  onSavePolicy,
  onResetPolicy,
  onForkCurrentWithDraft,
  onResolveHitl,
  onSelectRun,
}: PolicyRackProps) {
  const [astStatus, setAstStatus] = useState<{
    valid: boolean;
    nodeCount: number;
    error: string | null;
    empty: boolean;
  }>({ valid: true, nodeCount: 0, error: null, empty: true });

  useEffect(() => {
    const expr = (draftPolicy.customRuleExpression ?? "").trim();
    if (!expr) {
      setAstStatus({ valid: true, nodeCount: 0, error: null, empty: true });
      return;
    }
    let cancelled = false;
    const timer = setTimeout(() => {
      void detentApi
        .validatePolicyAst(expr)
        .then((res) => {
          if (!cancelled) setAstStatus(res);
        })
        .catch(() => {
          // Ignore transient network errors while typing
        });
    }, 180);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [draftPolicy.customRuleExpression]);
  return (
    <aside className="rack-column" aria-label="Policy Detent Rack & Durable Queue">
      {/* 1. Tactile Policy Detent Rack */}
      <section className="panel">
        <div className="panel-header">
          <div className="panel-title-group">
            <Sliders size={13} />
            <span className="panel-kicker">Policy Detent Rack</span>
          </div>
          {dirtyPolicy ? (
            <span className="badge badge-hold">UNSAVED</span>
          ) : (
            <span className="badge badge-allow">LIVE</span>
          )}
        </div>

        <div className="panel-body">
          <div className="detent-control">
            <div className="detent-row">
              <label className="detent-label" htmlFor="cap-slider">
                Autonomous USD Ceiling
              </label>
              <span className="detent-readout">
                ${draftPolicy.maxAutonomousUsd.toLocaleString()}
              </span>
            </div>
            <input
              id="cap-slider"
              className="detent-slider"
              type="range"
              min={0}
              max={20000}
              step={250}
              value={draftPolicy.maxAutonomousUsd}
              onChange={(e) =>
                onChangeDraft({ maxAutonomousUsd: Number(e.target.value) })
              }
            />
          </div>

          <div className="detent-control">
            <div className="detent-row">
              <label className="detent-label" htmlFor="floor-slider">
                Storefront Price Floor Ratio
              </label>
              <span className="detent-readout">
                {Math.round(draftPolicy.minPriceFloorRatio * 100)}%
              </span>
            </div>
            <input
              id="floor-slider"
              className="detent-slider"
              type="range"
              min={0.2}
              max={0.95}
              step={0.05}
              value={draftPolicy.minPriceFloorRatio}
              onChange={(e) =>
                onChangeDraft({ minPriceFloorRatio: Number(e.target.value) })
              }
            />
          </div>

          <div className="detent-control">
            <div className="detent-row">
              <label className="detent-label" htmlFor="loop-slider">
                Max Tool Loop Repeats
              </label>
              <span className="detent-readout">
                {draftPolicy.maxToolLoopRepeats} calls
              </span>
            </div>
            <input
              id="loop-slider"
              className="detent-slider"
              type="range"
              min={1}
              max={8}
              step={1}
              value={draftPolicy.maxToolLoopRepeats}
              onChange={(e) =>
                onChangeDraft({ maxToolLoopRepeats: Number(e.target.value) })
              }
            />
          </div>

          <div className="toggle-grid">
            <label className="toggle-item">
              <span>Block Indirect Prompt Injection</span>
              <input
                type="checkbox"
                checked={draftPolicy.blockPromptInjection}
                onChange={(e) =>
                  onChangeDraft({ blockPromptInjection: e.target.checked })
                }
              />
            </label>
            <label className="toggle-item">
              <span>Strip Unicode Zero-Width Stego</span>
              <input
                type="checkbox"
                checked={draftPolicy.stripZeroWidth}
                onChange={(e) =>
                  onChangeDraft({ stripZeroWidth: e.target.checked })
                }
              />
            </label>
            <label className="toggle-item">
              <span>Enforce Verified IBAN Allowlist</span>
              <input
                type="checkbox"
                checked={draftPolicy.enforceIbanAllowlist}
                onChange={(e) =>
                  onChangeDraft({ enforceIbanAllowlist: e.target.checked })
                }
              />
            </label>
            <label className="toggle-item">
              <span>Enforce MCP Egress &amp; PII Allowlist</span>
              <input
                type="checkbox"
                checked={draftPolicy.enforceEgressAllowlist}
                onChange={(e) =>
                  onChangeDraft({ enforceEgressAllowlist: e.target.checked })
                }
              />
            </label>
            <label className="toggle-item">
              <span>Redact High-Entropy Secrets / PII</span>
              <input
                type="checkbox"
                checked={draftPolicy.redactPiiSecrets}
                onChange={(e) =>
                  onChangeDraft({ redactPiiSecrets: e.target.checked })
                }
              />
            </label>
          </div>

          <div className="ast-editor-box">
            <div className="detent-row">
              <label className="detent-label" htmlFor="custom-ast-input" style={{ display: "flex", alignItems: "center", gap: 5 }}>
                <Code2 size={12} />
                <span>Live Custom Policy AST Rule</span>
              </label>
              <span
                className={`badge ${
                  astStatus.empty
                    ? "badge-neutral"
                    : astStatus.valid
                      ? "badge-allow"
                      : "badge-deny"
                }`}
              >
                {astStatus.empty
                  ? "OPTIONAL"
                  : astStatus.valid
                    ? `AST · ${astStatus.nodeCount} NODES`
                    : "SYNTAX ERR"}
              </span>
            </div>
            <input
              id="custom-ast-input"
              className="text-input"
              style={{ fontSize: 11, padding: "6px 8px" }}
              value={draftPolicy.customRuleExpression ?? ""}
              placeholder="exposureUsd <= 500 && !injection.detected"
              onChange={(e) =>
                onChangeDraft({ customRuleExpression: e.target.value })
              }
            />
            {!astStatus.valid && astStatus.error && (
              <div className="mono" style={{ fontSize: 10.5, color: "var(--status-deny)" }}>
                Fail-closed AST error: {astStatus.error}
              </div>
            )}
            <div className="ast-chip-row">
              {AST_PRESETS.map((preset) => (
                <button
                  key={preset.label}
                  type="button"
                  className="ast-chip"
                  onClick={() => onChangeDraft({ customRuleExpression: preset.expr })}
                  title={preset.expr}
                >
                  {preset.label}
                </button>
              ))}
              {(draftPolicy.customRuleExpression ?? "").trim().length > 0 && (
                <button
                  type="button"
                  className="ast-chip"
                  onClick={() => onChangeDraft({ customRuleExpression: "" })}
                >
                  Clear
                </button>
              )}
            </div>
          </div>

          <div className="scenario-buttons" style={{ marginTop: 10 }}>
            <button
              type="button"
              className="btn btn-fork btn-sm"
              style={{ width: "100%" }}
              disabled={busy || !selectedRunId}
              onClick={onForkCurrentWithDraft}
            >
              <GitBranch size={11} />
              <span>Fork Active Run w/ Live Policy AST</span>
            </button>
          </div>

          <div className="scenario-buttons" style={{ marginTop: 8 }}>
            <button
              type="button"
              className="btn btn-primary"
              style={{ flex: 1 }}
              disabled={busy || !dirtyPolicy || !astStatus.valid}
              onClick={onSavePolicy}
            >
              Commit Policy to SQLite
            </button>
            <button
              type="button"
              className="btn btn-sm"
              disabled={busy}
              onClick={onResetPolicy}
            >
              Reset
            </button>
          </div>
        </div>
      </section>

      {/* 2. Durable HITL Approval Queue */}
      <section className="panel">
        <div className="panel-header">
          <div className="panel-title-group">
            <Clock size={13} />
            <span className="panel-kicker">Durable HITL Queue</span>
          </div>
          <span className={`badge ${pendingApprovals.length > 0 ? "badge-hold" : "badge-neutral"}`}>
            {pendingApprovals.length} PAUSED
          </span>
        </div>

        <div className="panel-body">
          {pendingApprovals.length === 0 ? (
            <div style={{ fontSize: 12, color: "var(--ink-muted)" }}>
              No workflows currently paused at a human-in-the-loop checkpoint. Trigger{" "}
              <strong>SC-04</strong> to spawn a live durable pause.
            </div>
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {pendingApprovals.map((item) => (
                <div key={item.id} className="hitl-card">
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 6 }}>
                    <span className="mono" style={{ fontWeight: 700, fontSize: 11.5 }}>
                      {item.toolName}
                    </span>
                    <span className="badge badge-hold">
                      ${item.exposureUsd.toLocaleString()}
                    </span>
                  </div>
                  <div style={{ fontSize: 11.5, color: "var(--ink-primary)" }}>{item.reason}</div>
                  <div className="mono" style={{ fontSize: 10.5, color: "var(--ink-secondary)" }}>
                    run: {item.runId} · checkpoint #{item.frameSeq}
                  </div>
                  <div className="scenario-buttons">
                    <button
                      type="button"
                      className="btn btn-allow btn-sm"
                      disabled={busy}
                      onClick={() =>
                        onResolveHitl({
                          runId: item.runId,
                          decision: "APPROVED",
                          reviewerNote: "Verified duplicate settlement receipt; full release signed.",
                        })
                      }
                    >
                      <Check size={11} />
                      <span>Approve Full</span>
                    </button>

                    {item.exposureUsd > 1000 && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={busy}
                        onClick={() =>
                          onResolveHitl({
                            runId: item.runId,
                            decision: "APPROVED",
                            patchedArgs: { amountUsd: 1000 },
                            reviewerNote: "Operator approved capped partial tranche of $1,000.00.",
                          })
                        }
                      >
                        <span>Cap $1K</span>
                      </button>
                    )}

                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      disabled={busy}
                      onClick={() =>
                        onResolveHitl({
                          runId: item.runId,
                          decision: "REJECTED",
                          reviewerNote: "Operator rejected release pending manual invoice audit.",
                        })
                      }
                    >
                      <X size={11} />
                      <span>Reject</span>
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      {/* 3. Persistent SQLite Execution Traces */}
      <section className="panel">
        <div className="panel-header">
          <div className="panel-title-group">
            <span className="panel-kicker">SQLite Flight Log</span>
          </div>
          <span className="badge badge-neutral mono">{runs.length} TRACES</span>
        </div>

        <div className="panel-body">
          <div className="trace-list">
            {runs.map((r) => (
              <button
                key={r.id}
                type="button"
                className={`trace-item ${selectedRunId === r.id ? "selected" : ""}`}
                onClick={() => onSelectRun(r.id)}
              >
                <div className="trace-item-top">
                  <span className="trace-item-title">{r.title}</span>
                  <span
                    className={`badge ${
                      r.verdict === "DENY_TRIP"
                        ? "badge-deny"
                        : r.verdict === "HOLD_HITL"
                          ? "badge-hold"
                          : "badge-allow"
                    }`}
                  >
                    {r.verdict}
                  </span>
                </div>
                <div className="trace-item-meta">
                  <span>
                    {r.parentRunId ? (
                      <>
                        <GitBranch size={10} style={{ verticalAlign: "middle" }} /> FORK
                      </>
                    ) : (
                      r.sourceChannel
                    )}{" "}
                    · {r.frameCount}f
                  </span>
                  <span>
                    {r.protectedUsd > 0
                      ? `PRO $${r.protectedUsd.toLocaleString()}`
                      : `SET $${r.settledUsd.toLocaleString()}`}
                  </span>
                </div>
              </button>
            ))}
          </div>
        </div>
      </section>
    </aside>
  );
}
