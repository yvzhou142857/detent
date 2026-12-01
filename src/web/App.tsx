import { useCallback, useEffect, useState } from "react";
import type {
  DetentProofBundle,
  ExecutionRun,
  ForkReplayResult,
  HitlApprovalRecord,
  LlmByokConfig,
  PolicyConfig,
  PolicyPatch,
  RunDetail,
  ScenarioDefinition,
  SystemMetrics,
  TamperProbeResult,
} from "../shared/types.js";
import { detentApi } from "./api/client.js";
import { FrameInspector } from "./components/FrameInspector.js";
import { OscilloscopeTrack } from "./components/OscilloscopeTrack.js";
import { PolicyRack } from "./components/PolicyRack.js";
import { TelemetryHeader } from "./components/TelemetryHeader.js";
import {
  CustomPayloadModal,
  McpWireModal,
  TamperProbeModal,
} from "./components/ToolModals.js";

export function App() {
  const [metrics, setMetrics] = useState<SystemMetrics | null>(null);
  const [scenarios, setScenarios] = useState<ScenarioDefinition[]>([]);
  const [runs, setRuns] = useState<ExecutionRun[]>([]);
  const [selectedDetail, setSelectedDetail] = useState<RunDetail | null>(null);
  const [selectedSeq, setSelectedSeq] = useState<number>(2);
  const [livePolicy, setLivePolicy] = useState<PolicyConfig | null>(null);
  const [draftPolicy, setDraftPolicy] = useState<PolicyConfig | null>(null);
  const [dirtyPolicy, setDirtyPolicy] = useState(false);
  const [pendingApprovals, setPendingApprovals] = useState<HitlApprovalRecord[]>([]);
  const [forkOverlay, setForkOverlay] = useState<ForkReplayResult | null>(null);
  const [tamperResult, setTamperResult] = useState<TamperProbeResult | null>(null);
  const [lastExportedProof, setLastExportedProof] = useState<DetentProofBundle | null>(null);
  const [showCustomModal, setShowCustomModal] = useState(false);
  const [showMcpModal, setShowMcpModal] = useState(false);
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<string | null>(null);

  const notify = useCallback((msg: string) => {
    setToast(msg);
    setTimeout(() => {
      setToast((prev) => (prev === msg ? null : prev));
    }, 3600);
  }, []);

  const pickDefaultSeq = (detail: RunDetail): number => {
    const interesting = detail.frames.find(
      (f) => f.kind === "POLICY_KERNEL" && f.verdict !== "ALLOW"
    );
    if (interesting) return interesting.seq;
    const gate = detail.frames.find((f) => f.kind === "POLICY_KERNEL");
    return gate ? gate.seq : Math.max(0, detail.frames.length - 1);
  };

  const refreshShell = useCallback(async (focusRunId?: string) => {
    const [m, scs, pol, runList, pending] = await Promise.all([
      detentApi.getMetrics(),
      detentApi.getScenarios(),
      detentApi.getPolicy(),
      detentApi.getRuns(40),
      detentApi.getPendingApprovals(),
    ]);
    setMetrics(m);
    setScenarios(scs);
    setLivePolicy(pol);
    setDraftPolicy((prev) => (prev ? prev : pol));
    setRuns(runList);
    setPendingApprovals(pending);

    const targetId =
      focusRunId ??
      runList.find((r) => r.scenarioId === "sc_payout_injection" && !r.parentRunId)?.id ??
      runList[0]?.id;

    if (targetId) {
      const detail = await detentApi.getRunDetail(targetId);
      setSelectedDetail(detail);
      setSelectedSeq(pickDefaultSeq(detail));
    }
  }, []);

  useEffect(() => {
    void refreshShell();
  }, [refreshShell]);

  const handleSelectRun = async (runId: string) => {
    setBusy(true);
    try {
      const detail = await detentApi.getRunDetail(runId);
      setSelectedDetail(detail);
      setSelectedSeq(pickDefaultSeq(detail));
      setForkOverlay(null);
    } finally {
      setBusy(false);
    }
  };

  const handleRunScenario = async (scenarioId: string) => {
    setBusy(true);
    try {
      const detail = await detentApi.executeRun({ scenarioId });
      setForkOverlay(null);
      await refreshShell(detail.run.id);
      notify(`Executed ${detail.run.title} -> ${detail.run.verdict}`);
    } catch (e) {
      notify(e instanceof Error ? e.message : "Scenario run failed");
    } finally {
      setBusy(false);
    }
  };

  const handleCustomPayload = async (params: {
    title: string;
    payload: Record<string, unknown>;
    byok?: LlmByokConfig;
  }) => {
    setBusy(true);
    try {
      const detail = await detentApi.executeRun(params);
      setShowCustomModal(false);
      setForkOverlay(null);
      await refreshShell(detail.run.id);
      notify(`Custom payload completed: ${detail.run.verdict}`);
    } catch (e) {
      notify(e instanceof Error ? e.message : "Custom execution failed");
    } finally {
      setBusy(false);
    }
  };

  const handleFork = async (params: {
    forkFromSeq: number;
    policyOverride: PolicyPatch;
    label: string;
  }) => {
    if (!selectedDetail) return;
    setBusy(true);
    try {
      const res = await detentApi.forkRun(selectedDetail.run.id, params);
      setForkOverlay(res);
      const [m, runList, pending] = await Promise.all([
        detentApi.getMetrics(),
        detentApi.getRuns(40),
        detentApi.getPendingApprovals(),
      ]);
      setMetrics(m);
      setRuns(runList);
      setPendingApprovals(pending);
      notify(
        `Forked @ #${res.forkedFromSeq}: ${res.reusedFrameCount} receipts reused, Δ Protected $${res.deltaProtectedUsd.toLocaleString()}`
      );
    } catch (e) {
      notify(e instanceof Error ? e.message : "Fork replay failed");
    } finally {
      setBusy(false);
    }
  };

  const handleForkWithDraftPolicy = (seq: number) => {
    if (!draftPolicy) return;
    const trimmedCustom = (draftPolicy.customRuleExpression ?? "").trim();
    void handleFork({
      forkFromSeq: seq,
      policyOverride: {
        maxAutonomousUsd: draftPolicy.maxAutonomousUsd,
        minPriceFloorRatio: draftPolicy.minPriceFloorRatio,
        maxToolLoopRepeats: draftPolicy.maxToolLoopRepeats,
        blockPromptInjection: draftPolicy.blockPromptInjection,
        stripZeroWidth: draftPolicy.stripZeroWidth,
        enforceIbanAllowlist: draftPolicy.enforceIbanAllowlist,
        enforceEgressAllowlist: draftPolicy.enforceEgressAllowlist,
        redactPiiSecrets: draftPolicy.redactPiiSecrets,
        customRuleExpression: trimmedCustom,
      },
      label: trimmedCustom
        ? `Custom AST Rule Fork`
        : "Live Rack Policy Counterfactual",
    });
  };

  const handleSavePolicy = async () => {
    if (!draftPolicy) return;
    setBusy(true);
    try {
      const updated = await detentApi.updatePolicy({
        maxAutonomousUsd: draftPolicy.maxAutonomousUsd,
        minPriceFloorRatio: draftPolicy.minPriceFloorRatio,
        maxToolLoopRepeats: draftPolicy.maxToolLoopRepeats,
        blockPromptInjection: draftPolicy.blockPromptInjection,
        stripZeroWidth: draftPolicy.stripZeroWidth,
        enforceIbanAllowlist: draftPolicy.enforceIbanAllowlist,
        enforceEgressAllowlist: draftPolicy.enforceEgressAllowlist,
        redactPiiSecrets: draftPolicy.redactPiiSecrets,
        customRuleExpression: (draftPolicy.customRuleExpression ?? "").trim(),
      });
      setLivePolicy(updated);
      setDraftPolicy(updated);
      setDirtyPolicy(false);
      notify("Live Policy Detent profile committed to SQLite WAL.");
    } catch (e) {
      notify(e instanceof Error ? e.message : "Failed to commit policy");
    } finally {
      setBusy(false);
    }
  };

  const handleResolveHitl = async (params: {
    runId: string;
    decision: "APPROVED" | "REJECTED";
    patchedArgs?: Record<string, unknown>;
    reviewerNote: string;
  }) => {
    setBusy(true);
    try {
      const resumed = await detentApi.resumeHitl(params.runId, {
        decision: params.decision,
        patchedArgs: params.patchedArgs,
        reviewerNote: params.reviewerNote,
      });
      setForkOverlay(null);
      await refreshShell(resumed.run.id);
      notify(`HITL ${params.decision}: resumed ${resumed.run.id} -> ${resumed.run.status}`);
    } catch (e) {
      notify(e instanceof Error ? e.message : "HITL resume failed");
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyChain = async () => {
    if (!selectedDetail) return;
    setBusy(true);
    try {
      const res = await detentApi.verifyChain(selectedDetail.run.id);
      setSelectedDetail({ ...selectedDetail, chainVerification: res });
      notify(
        res.valid
          ? `Cryptographic chain VERIFIED (${res.checkedFrames} frames in ${res.verifiedInMs} ms)`
          : `ALERT: Broken chain at frame #${res.firstBrokenSeq}`
      );
    } finally {
      setBusy(false);
    }
  };

  const handleTamperProbe = async (seq: number) => {
    if (!selectedDetail) return;
    setBusy(true);
    try {
      const res = await detentApi.runTamperProbe(selectedDetail.run.id, seq);
      setTamperResult(res);
    } finally {
      setBusy(false);
    }
  };

  const handleExportProof = async () => {
    if (!selectedDetail) return;
    setBusy(true);
    try {
      const bundle = await detentApi.exportProofBundle(selectedDetail.run.id);
      setLastExportedProof(bundle);
      const blob = new Blob([JSON.stringify(bundle, null, 2)], {
        type: "application/json",
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${selectedDetail.run.id}.detent-proof.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      notify(`Exported offline proof ${selectedDetail.run.id}.detent-proof.json (Ed25519 sealed)`);
    } catch (e) {
      notify(e instanceof Error ? e.message : "Failed to export proof bundle");
    } finally {
      setBusy(false);
    }
  };

  const handleCallMcp = async (envelope: Record<string, unknown>) => {
    const res = await detentApi.callMcpRaw(envelope);
    const [m, runList, pending] = await Promise.all([
      detentApi.getMetrics(),
      detentApi.getRuns(40),
      detentApi.getPendingApprovals(),
    ]);
    setMetrics(m);
    setRuns(runList);
    setPendingApprovals(pending);
    return res;
  };

  const activeFrame =
    selectedDetail?.frames.find((f) => f.seq === selectedSeq) ??
    selectedDetail?.frames[0] ??
    null;

  return (
    <div className="app-shell">
      <TelemetryHeader
        metrics={metrics}
        scenarios={scenarios}
        activeScenarioId={selectedDetail?.run.scenarioId ?? null}
        busy={busy}
        onRunScenario={(id) => void handleRunScenario(id)}
        onOpenCustomModal={() => setShowCustomModal(true)}
        onOpenMcpModal={() => setShowMcpModal(true)}
      />

      <main className="bench-layout">
        <div className="primary-column">
          {selectedDetail ? (
            <>
              <OscilloscopeTrack
                run={selectedDetail.run}
                frames={selectedDetail.frames}
                selectedSeq={selectedSeq}
                forkResult={forkOverlay}
                busy={busy}
                onSelectSeq={setSelectedSeq}
                onQuickFork={(p) => void handleFork(p)}
                onClearFork={() => setForkOverlay(null)}
              />

              {activeFrame && (
                <FrameInspector
                  frame={activeFrame}
                  chainVerification={selectedDetail.chainVerification}
                  livePolicy={draftPolicy}
                  lastExportedProof={lastExportedProof}
                  busy={busy}
                  onForkFromFrame={handleForkWithDraftPolicy}
                  onVerifyChain={() => void handleVerifyChain()}
                  onRunTamperProbe={(seq) => void handleTamperProbe(seq)}
                  onExportProof={() => void handleExportProof()}
                />
              )}
            </>
          ) : (
            <section className="panel">
              <div className="panel-body mono">
                Initializing DETENT Kernel &amp; verifying SQLite WAL flight recorder...
              </div>
            </section>
          )}
        </div>

        {draftPolicy && (
          <PolicyRack
            draftPolicy={draftPolicy}
            dirtyPolicy={dirtyPolicy}
            pendingApprovals={pendingApprovals}
            runs={runs}
            selectedRunId={selectedDetail?.run.id ?? null}
            busy={busy}
            onChangeDraft={(patch) => {
              setDraftPolicy((prev) => (prev ? { ...prev, ...patch } : prev));
              setDirtyPolicy(true);
            }}
            onSavePolicy={() => void handleSavePolicy()}
            onResetPolicy={() => {
              if (livePolicy) {
                setDraftPolicy(livePolicy);
                setDirtyPolicy(false);
              }
            }}
            onForkCurrentWithDraft={() => {
              const targetSeq =
                selectedDetail?.run.scenarioId === "sc_repricing_loop"
                  ? (selectedDetail.frames.find((f) => f.kind === "POLICY_KERNEL")?.seq ?? 2)
                  : selectedSeq;
              handleForkWithDraftPolicy(targetSeq);
            }}
            onResolveHitl={(p) => void handleResolveHitl(p)}
            onSelectRun={(id) => void handleSelectRun(id)}
          />
        )}
      </main>

      {tamperResult && (
        <TamperProbeModal result={tamperResult} onClose={() => setTamperResult(null)} />
      )}

      {showCustomModal && (
        <CustomPayloadModal
          busy={busy}
          onSubmit={(p) => void handleCustomPayload(p)}
          onClose={() => setShowCustomModal(false)}
        />
      )}

      {showMcpModal && (
        <McpWireModal
          onCallMcp={handleCallMcp}
          onInspectRun={(id) => void handleSelectRun(id)}
          onClose={() => setShowMcpModal(false)}
        />
      )}

      {toast && (
        <div
          className="toast-banner"
          role="status"
          title="Click to dismiss"
          onClick={() => setToast(null)}
        >
          {toast}
        </div>
      )}
    </div>
  );
}
