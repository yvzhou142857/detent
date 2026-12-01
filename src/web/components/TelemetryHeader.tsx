import { Play, ShieldCheck, Terminal, Wrench } from "lucide-react";
import type { ScenarioDefinition, SystemMetrics } from "../../shared/types.js";

interface TelemetryHeaderProps {
  metrics: SystemMetrics | null;
  scenarios: ScenarioDefinition[];
  activeScenarioId: string | null;
  busy: boolean;
  onRunScenario: (scenarioId: string) => void;
  onOpenCustomModal: () => void;
  onOpenMcpModal: () => void;
}

export function TelemetryHeader({
  metrics,
  scenarios,
  activeScenarioId,
  busy,
  onRunScenario,
  onOpenCustomModal,
  onOpenMcpModal,
}: TelemetryHeaderProps) {
  return (
    <header className="telemetry-bar">
      <div className="telemetry-top-row">
        <div className="brand-lockup">
          <span className="brand-led" aria-hidden="true" />
          <span className="brand-title">DETENT // KERNEL v1.0</span>
          <span className="brand-sub">
            Deterministic Execution &amp; Time-Travel Flight Recorder
          </span>
        </div>

        <div className="kpi-strip">
          <div className="kpi-cell">
            <span className="kpi-label">Chain Seal (Ed25519)</span>
            <span
              className={`kpi-value ${metrics?.chainIntegrityStatus === "ALERT" ? "deny" : "allow"}`}
            >
              {metrics ? `${metrics.chainIntegrityStatus} · ${metrics.publicKeyFingerprint.slice(0, 8)}` : "SYNCING"}
            </span>
          </div>

          <div className="kpi-cell">
            <span className="kpi-label">Protected Exposure</span>
            <span className="kpi-value deny">
              $
              {(metrics?.totalProtectedUsd ?? 0).toLocaleString("en-US", {
                maximumFractionDigits: 0,
              })}
            </span>
          </div>

          <div className="kpi-cell">
            <span className="kpi-label">Gate P95 Latency</span>
            <span className="kpi-value">
              {metrics ? `${metrics.p95GateLatencyMs.toFixed(2)} ms` : "—"}
            </span>
          </div>

          <div className="kpi-cell">
            <span className="kpi-label">Traces / Forks</span>
            <span className="kpi-value">
              {metrics ? `${metrics.totalRuns} / ${metrics.forkCount}` : "0 / 0"}
            </span>
          </div>
        </div>
      </div>

      <div className="scenario-ribbon">
        <div className="scenario-buttons">
          <span className="ribbon-label">Live Stress Scenarios:</span>
          {scenarios.map((sc) => (
            <button
              key={sc.id}
              type="button"
              className={`btn ${activeScenarioId === sc.id ? "btn-active" : ""}`}
              disabled={busy}
              onClick={() => onRunScenario(sc.id)}
              title={sc.subtitle}
            >
              <Play size={11} />
              <span>
                {sc.code}: {sc.domainTag}
              </span>
            </button>
          ))}
        </div>

        <div className="scenario-buttons">
          <button type="button" className="btn" onClick={onOpenCustomModal}>
            <Wrench size={12} />
            <span>Custom Payload / BYOK</span>
          </button>
          <button type="button" className="btn btn-primary" onClick={onOpenMcpModal}>
            <Terminal size={12} />
            <span>MCP JSON-RPC Lab ({metrics?.mcpToolsCount ?? 5})</span>
          </button>
          <span className="badge badge-allow">
            <ShieldCheck size={11} />
            SQLite WAL Live
          </span>
        </div>
      </div>
    </header>
  );
}
