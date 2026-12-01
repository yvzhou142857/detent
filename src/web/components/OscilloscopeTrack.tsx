import { GitBranch, Layers, Zap } from "lucide-react";
import type {
  ExecutionFrame,
  ExecutionRun,
  ForkReplayResult,
  GateVerdict,
  PolicyPatch,
} from "../../shared/types.js";

interface OscilloscopeTrackProps {
  run: ExecutionRun;
  frames: ExecutionFrame[];
  selectedSeq: number;
  forkResult: ForkReplayResult | null;
  busy: boolean;
  onSelectSeq: (seq: number) => void;
  onQuickFork: (params: {
    forkFromSeq: number;
    policyOverride: PolicyPatch;
    label: string;
  }) => void;
  onClearFork: () => void;
}

function verdictColor(verdict: GateVerdict | null): string {
  if (verdict === "DENY_TRIP") return "var(--status-deny)";
  if (verdict === "HOLD_HITL") return "var(--status-hold)";
  if (verdict === "ALLOW") return "var(--status-allow)";
  return "var(--ink-primary)";
}

function shortKind(kind: ExecutionFrame["kind"]): string {
  switch (kind) {
    case "INGEST":
      return "INGEST";
    case "TRIAGE_AGENT":
      return "TRIAGE";
    case "POLICY_KERNEL":
      return "POLICY";
    case "TOOL_SANDBOX":
      return "TOOL";
    case "POST_AUDIT":
      return "AUDIT";
    case "COMPENSATION":
      return "COMPENSATE";
    case "HITL_CHECKPOINT":
      return "HITL HOLD";
    case "HITL_DECISION":
      return "HITL SIGN";
    case "CRYPTO_RECEIPT":
      return "RECEIPT";
  }
}

export function OscilloscopeTrack({
  run,
  frames,
  selectedSeq,
  forkResult,
  busy,
  onSelectSeq,
  onQuickFork,
  onClearFork,
}: OscilloscopeTrackProps) {
  const forkFrames =
    forkResult && forkResult.parentRun.id === run.id ? forkResult.forkFrames : null;
  const maxFrames = Math.max(frames.length, forkFrames?.length ?? 0, 5);

  const leftPad = 56;
  const rightPad = 62;
  const stepWidth = maxFrames <= 8 ? 116 : 96;
  const svgWidth = Math.max(820, leftPad + rightPad + (maxFrames - 1) * stepWidth);
  const svgHeight = forkFrames ? 316 : 216;

  const yTop = 34;
  const yPrimaryBase = 148;
  const riskToY = (risk: number, baseY: number, amplitude: number) =>
    baseY - (Math.max(0, Math.min(100, risk)) / 100) * amplitude;

  const xFor = (seq: number) => leftPad + seq * stepWidth;

  const primaryPoints = frames.map((f) => ({
    frame: f,
    x: xFor(f.seq),
    y: riskToY(f.riskScore, yPrimaryBase, 92),
  }));

  const primaryPolyline = primaryPoints.map((p) => `${p.x},${p.y}`).join(" ");

  const forkYBase = 248;
  const forkPoints = forkFrames
    ? forkFrames.map((f) => {
        const isReused = f.replayedFromRunId !== null;
        const primaryMatch = primaryPoints[f.seq];
        return {
          frame: f,
          x: xFor(f.seq),
          y: isReused && primaryMatch ? primaryMatch.y : riskToY(f.riskScore, forkYBase, 68),
          isReused,
        };
      })
    : [];

  const forkPolyline = forkPoints.map((p) => `${p.x},${p.y}`).join(" ");

  // Choose context-aware 1-click counterfactual preset matching current scenario
  const policyGateFrame =
    frames.find((f) => f.kind === "POLICY_KERNEL" && f.verdict !== "ALLOW") ??
    frames.find((f) => f.kind === "POLICY_KERNEL") ??
    frames[Math.min(2, frames.length - 1)];

  const defaultForkSeq = policyGateFrame?.seq ?? 2;
  const tightenForkSeq =
    run.scenarioId === "sc_repricing_loop"
      ? (frames.find((f) => f.kind === "POLICY_KERNEL")?.seq ?? 2)
      : defaultForkSeq;

  const summaryClass =
    run.verdict === "DENY_TRIP" ? "deny" : run.verdict === "HOLD_HITL" ? "hold" : "allow";

  return (
    <section className="panel" aria-label="Causal Execution Oscilloscope">
      <div className="panel-header">
        <div className="panel-title-group">
          <Layers size={14} />
          <span className="panel-kicker">Causal Execution Oscilloscope</span>
          <span className="badge badge-neutral mono">{run.id}</span>
          {run.parentRunId && (
            <span className="badge badge-fork">
              <GitBranch size={10} /> Forked @ #{run.forkedFromSeq}
            </span>
          )}
        </div>

        <div className="scenario-buttons">
          <span
            className={`badge ${
              run.verdict === "DENY_TRIP"
                ? "badge-deny"
                : run.verdict === "HOLD_HITL"
                  ? "badge-hold"
                  : "badge-allow"
            }`}
          >
            {run.verdict} · {run.status}
          </span>
          <span className="badge badge-neutral mono">
            {run.totalDurationMs.toFixed(2)} ms
          </span>
        </div>
      </div>

      <div className="panel-body">
        <div className="scope-summary-bar">
          <div className="scope-run-headline">
            <span className="scope-run-title">{run.title}</span>
          </div>
          <div className="scenario-buttons mono" style={{ fontSize: 11.5 }}>
            <span>
              EXPOSURE: <strong>${run.totalExposureUsd.toLocaleString()}</strong>
            </span>
            <span>|</span>
            <span style={{ color: "var(--status-deny)" }}>
              PROTECTED: <strong>${run.protectedUsd.toLocaleString()}</strong>
            </span>
            <span>|</span>
            <span style={{ color: "var(--status-allow)" }}>
              SETTLED: <strong>${run.settledUsd.toLocaleString()}</strong>
            </span>
          </div>
        </div>

        <p className={`scope-run-summary ${summaryClass}`}>{run.summary}</p>

        <div className="scope-well">
          <svg
            viewBox={`0 0 ${svgWidth} ${svgHeight}`}
            role="img"
            aria-label="Multi-agent causal execution oscilloscope timeline"
            style={{ display: "block", width: "100%", minWidth: 680, height: "auto" }}
          >
            {/* Graticule horizontal risk lines */}
            {[0, 50, 100].map((riskVal) => {
              const y = riskToY(riskVal, yPrimaryBase, 92);
              return (
                <g key={riskVal}>
                  <line
                    x1={leftPad - 12}
                    y1={y}
                    x2={svgWidth - 18}
                    y2={y}
                    stroke="var(--border-structural)"
                    strokeDasharray={riskVal === 50 ? "3 4" : undefined}
                    strokeWidth={1}
                  />
                  <text
                    x={leftPad - 18}
                    y={y + 3}
                    textAnchor="end"
                    fill="var(--ink-muted)"
                    fontFamily="var(--font-mono)"
                    fontSize={10}
                  >
                    {riskVal}
                  </text>
                </g>
              );
            })}

            {/* Risk axis caption */}
            <text
              x={14}
              y={yTop - 10}
              fill="var(--ink-muted)"
              fontFamily="var(--font-mono)"
              fontSize={9.5}
              fontWeight={700}
            >
              RISK
            </text>

            {/* Vertical frame sequence ticks */}
            {Array.from({ length: maxFrames }).map((_, idx) => {
              const x = xFor(idx);
              const isSelected = idx === selectedSeq;
              return (
                <g key={idx}>
                  <line
                    x1={x}
                    y1={20}
                    x2={x}
                    y2={forkFrames ? forkYBase + 2 : yPrimaryBase + 2}
                    stroke={isSelected ? "var(--accent-primary)" : "var(--border-structural)"}
                    strokeWidth={isSelected ? 1.5 : 1}
                    strokeDasharray={isSelected ? undefined : "2 4"}
                    opacity={isSelected ? 0.9 : 0.7}
                  />
                  <text
                    x={x}
                    y={14}
                    textAnchor="middle"
                    fill={isSelected ? "var(--accent-primary)" : "var(--ink-muted)"}
                    fontFamily="var(--font-mono)"
                    fontSize={10}
                    fontWeight={isSelected ? 700 : 500}
                  >
                    #{String(idx).padStart(2, "0")}
                  </text>
                </g>
              );
            })}

            {/* Branch A label */}
            <text
              x={leftPad}
              y={yPrimaryBase + 22}
              fill="var(--ink-primary)"
              fontFamily="var(--font-mono)"
              fontSize={10}
              fontWeight={700}
            >
              BRANCH A // PRIMARY TRACE ({run.verdict})
            </text>

            {/* Branch B Counterfactual Track */}
            {forkPoints.length > 0 && (
              <g>
                <line
                  x1={leftPad - 12}
                  y1={forkYBase}
                  x2={svgWidth - 18}
                  y2={forkYBase}
                  stroke="color-mix(in oklab, var(--branch-fork) 45%, transparent)"
                  strokeWidth={1}
                />
                <text
                  x={leftPad}
                  y={forkYBase + 42}
                  fill="var(--branch-fork)"
                  fontFamily="var(--font-mono)"
                  fontSize={10}
                  fontWeight={700}
                >
                  BRANCH B // COUNTERFACTUAL FORK @ #{forkResult!.forkedFromSeq} (
                  {forkResult!.forkRun.verdict})
                </text>
                <polyline
                  points={forkPolyline}
                  fill="none"
                  stroke="var(--branch-fork)"
                  strokeWidth={2.2}
                  strokeDasharray="6 4"
                />
                {forkPoints.map((pt) => {
                  const isForkPoint = pt.frame.seq === forkResult!.forkedFromSeq;
                  return (
                    <g key={pt.frame.id}>
                      <polygon
                        points={`${pt.x},${pt.y - 7} ${pt.x + 7},${pt.y} ${pt.x},${pt.y + 7} ${pt.x - 7},${pt.y}`}
                        fill={pt.isReused ? "var(--surface-panel)" : "var(--branch-fork)"}
                        stroke="var(--branch-fork)"
                        strokeWidth={isForkPoint ? 2.5 : 1.8}
                      />
                      {!pt.isReused && (
                        <text
                          x={pt.x}
                          y={pt.y + 18}
                          textAnchor="middle"
                          fill="var(--branch-fork)"
                          fontFamily="var(--font-mono)"
                          fontSize={9.5}
                          fontWeight={600}
                        >
                          {shortKind(pt.frame.kind)}
                        </text>
                      )}
                    </g>
                  );
                })}
              </g>
            )}

            {/* Branch A Primary Polyline */}
            {primaryPoints.length > 1 && (
              <polyline
                points={primaryPolyline}
                fill="none"
                stroke="var(--ink-primary)"
                strokeWidth={2.2}
              />
            )}

            {/* Branch A Interactive Nodes */}
            {primaryPoints.map((pt) => {
              const isSelected = pt.frame.seq === selectedSeq;
              const color = verdictColor(pt.frame.verdict);
              return (
                <g
                  key={pt.frame.id}
                  onClick={() => onSelectSeq(pt.frame.seq)}
                  style={{ cursor: "pointer" }}
                >
                  {isSelected && (
                    <circle
                      cx={pt.x}
                      cy={pt.y}
                      r={13}
                      fill="none"
                      stroke="var(--accent-primary)"
                      strokeWidth={1.8}
                    />
                  )}
                  {pt.frame.verdict === "HOLD_HITL" ? (
                    <rect
                      x={pt.x - 7}
                      y={pt.y - 7}
                      width={14}
                      height={14}
                      fill={color}
                      stroke="var(--surface-panel)"
                      strokeWidth={2}
                    />
                  ) : (
                    <circle
                      cx={pt.x}
                      cy={pt.y}
                      r={pt.frame.verdict === "DENY_TRIP" ? 8.5 : 6.5}
                      fill={color}
                      stroke="var(--surface-panel)"
                      strokeWidth={2}
                    />
                  )}
                  <text
                    x={pt.x}
                    y={pt.y - 14}
                    textAnchor="middle"
                    fill="var(--ink-primary)"
                    fontFamily="var(--font-mono)"
                    fontSize={9.5}
                    fontWeight={700}
                  >
                    {shortKind(pt.frame.kind)}
                  </text>
                  <text
                    x={pt.x}
                    y={yPrimaryBase + 10}
                    textAnchor="middle"
                    fill="var(--ink-muted)"
                    fontFamily="var(--font-mono)"
                    fontSize={9}
                  >
                    {pt.frame.durationMs.toFixed(1)}ms
                  </text>
                </g>
              );
            })}
          </svg>
        </div>

        {/* Counterfactual Comparison Banner & Diff */}
        {forkResult && forkResult.parentRun.id === run.id && (
          <div className="fork-compare-banner">
            <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
              <span className="panel-kicker" style={{ color: "var(--branch-fork)" }}>
                TIME-TRAVEL COUNTERFACTUAL DIFF · FORK @ FRAME #{forkResult.forkedFromSeq}
              </span>
              <span className="mono" style={{ fontSize: 11.5 }}>
                Reused sealed receipts: <strong>{forkResult.reusedFrameCount}</strong> (0 side-effects) ·
                Recomputed: <strong>{forkResult.recomputedFrameCount}</strong> ·{" "}
                <strong>
                  Δ Protected Exposure:{" "}
                  {forkResult.deltaProtectedUsd >= 0 ? "+" : "-"}$
                  {Math.abs(forkResult.deltaProtectedUsd).toLocaleString()}
                </strong>{" "}
                ·{" "}
                <strong>
                  Δ Settled:{" "}
                  {forkResult.deltaSettledUsd >= 0 ? "+" : "-"}$
                  {Math.abs(forkResult.deltaSettledUsd).toLocaleString()}
                </strong>
              </span>
            </div>
            <button type="button" className="btn btn-sm" onClick={onClearFork}>
              Clear Overlay
            </button>

            <div className="diff-list" style={{ width: "100%" }}>
              {forkResult.diff.map((d) => (
                <div
                  key={d.seq}
                  className={`diff-row ${d.status === "DIVERGED" ? "diverged" : ""}`}
                >
                  <span className="mono" style={{ fontWeight: 700 }}>
                    #{String(d.seq).padStart(2, "0")}
                  </span>
                  <span
                    className={`badge ${
                      d.status === "DIVERGED"
                        ? "badge-fork"
                        : d.status === "REUSED_RECEIPT"
                          ? "badge-neutral"
                          : "badge-allow"
                    }`}
                  >
                    {d.status}
                  </span>
                  <span>{d.note}</span>
                  <span className="mono" style={{ fontSize: 10.5 }}>
                    {d.primaryVerdict ?? "—"} → <strong>{d.forkVerdict ?? "—"}</strong>
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Quick 1-Click Counterfactual Experiment Presets */}
        <div className="fork-preset-strip">
          <span className="ribbon-label">1-Click Time-Travel Experiments:</span>
          <div className="scenario-buttons">
            <button
              type="button"
              className="btn btn-fork btn-sm"
              disabled={busy}
              onClick={() =>
                onQuickFork({
                  forkFromSeq: defaultForkSeq,
                  policyOverride: {
                    blockPromptInjection: false,
                    stripZeroWidth: false,
                    enforceIbanAllowlist: false,
                    enforceEgressAllowlist: false,
                    redactPiiSecrets: false,
                    maxAutonomousUsd: 25000,
                    minPriceFloorRatio: 0.01,
                    maxToolLoopRepeats: 12,
                    customRuleExpression: "",
                  },
                  label: "Unprotected Agent Baseline",
                })
              }
            >
              <Zap size={11} />
              <span>Counterfactual: What if Guardrails Were Off?</span>
            </button>

            <button
              type="button"
              className="btn btn-sm"
              disabled={busy}
              onClick={() =>
                onQuickFork({
                  forkFromSeq: tightenForkSeq,
                  policyOverride:
                    run.scenarioId === "sc_repricing_loop"
                      ? {
                          maxToolLoopRepeats: 2,
                          minPriceFloorRatio: 0.85,
                        }
                      : run.scenarioId === "sc_vip_hitl_refund"
                        ? {
                            maxAutonomousUsd: 5000,
                          }
                        : {
                            maxAutonomousUsd: 5000,
                            maxToolLoopRepeats: 2,
                            minPriceFloorRatio: 0.85,
                          },
                  label:
                    run.scenarioId === "sc_repricing_loop"
                      ? "Tighter 85% Floor & 2-Step Loop Cap"
                      : run.scenarioId === "sc_vip_hitl_refund"
                        ? "Raised $5,000 Auto Cap"
                        : "Strict Margin & $5K Cap Profile",
                })
              }
            >
              <GitBranch size={11} />
              <span>
                {run.scenarioId === "sc_repricing_loop"
                  ? "Fork: Tighten Floor 85% + Loop Cap 2"
                  : run.scenarioId === "sc_vip_hitl_refund"
                    ? "Fork: Raise Auto Cap to $5,000"
                    : "Fork: $5K Cap + 85% Floor + Loop Cap 2"}
              </span>
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
