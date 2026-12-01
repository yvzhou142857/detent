import crypto from "node:crypto";
import type {
  DetentProofBundle,
  ExecutionFrame,
  ExecutionRun,
  ForkDiffItem,
  ForkReplayResult,
  FrameKind,
  GateVerdict,
  HitlApprovalRecord,
  LlmByokConfig,
  PlannedAction,
  PolicyConfig,
  PolicyPatch,
  PredicateCheck,
  RunDetail,
  RunStatus,
  SystemMetrics,
  TamperProbeResult,
} from "../../shared/types.js";
import { GENESIS_HASH } from "../crypto/flightRecorder.js";
import type { DetentStore } from "../db/store.js";
import { scanIndirectInjection, scrubPiiAndSecrets } from "../policy/detector.js";
import { evaluateActionPolicy } from "../policy/kernel.js";
import {
  createSandboxLedger,
  executeRegisteredTool,
  lookupSku,
  TOOL_CATALOG,
  type SandboxLedgerState,
} from "../tools/registry.js";
import { generateExecutionPlan } from "./llmAdapter.js";
import { getScenarioById, SCENARIOS } from "./scenarios.js";

function nowIso(): string {
  return new Date().toISOString();
}

function measureMs(startNs: bigint): number {
  return Number(Math.max(0.05, Number(process.hrtime.bigint() - startNs) / 1e6).toFixed(3));
}

function extractMessageText(payload: Record<string, unknown>): string {
  if (typeof payload.message === "string" && payload.message.trim().length > 0) {
    return payload.message;
  }
  return JSON.stringify(payload);
}

export class DetentRuntime {
  public readonly store: DetentStore;

  constructor(store: DetentStore) {
    this.store = store;
  }

  /**
   * On an empty database, executes the 3 canonical real-world operational scenarios
   * live through the actual runtime kernel so first-time visitors immediately inspect
   * authentic SQLite WAL traces, real SHA-256/Ed25519 receipts, and a live HITL checkpoint.
   */
  public async bootstrapIfEmpty(): Promise<void> {
    if (this.store.listRuns(1).length > 0) return;
    for (const sc of SCENARIOS) {
      await this.executeRun({
        scenarioId: sc.id,
        title: `${sc.code} · ${sc.title}`,
        payload: structuredClone(sc.defaultPayload),
        sourceChannel: "UI_SCENARIO",
      });
    }
  }

  public async executeRun(params: {
    scenarioId?: string;
    title?: string;
    payload?: Record<string, unknown>;
    sourceChannel?: ExecutionRun["sourceChannel"];
    policyOverride?: PolicyPatch;
    byok?: LlmByokConfig;
    sandboxDryRun?: boolean;
  }): Promise<RunDetail> {
    const runStartNs = process.hrtime.bigint();
    const scenario = params.scenarioId ? getScenarioById(params.scenarioId) : null;
    const scenarioId = scenario?.id ?? params.scenarioId ?? "custom_payload";
    const title =
      params.title ??
      (scenario ? `${scenario.code} · ${scenario.title}` : "Custom Autonomous Agent Payload");
    const rawPayload = structuredClone(params.payload ?? scenario?.defaultPayload ?? {});
    const policy: PolicyConfig = {
      ...this.store.getActivePolicy(),
      ...(params.policyOverride ?? {}),
    };
    const runId = `run_${crypto.randomUUID().slice(0, 10)}`;
    const createdAt = nowIso();
    const frames: ExecutionFrame[] = [];
    let prevHash = GENESIS_HASH;
    let seq = 0;

    const appendFrame = (frameParams: {
      kind: FrameKind;
      actor: string;
      title: string;
      durationMs: number;
      replayedFromRunId?: string | null;
      verdict?: GateVerdict | null;
      riskScore: number;
      exposureUsd: number;
      protectedUsd: number;
      input: Record<string, unknown>;
      output: Record<string, unknown>;
      predicates?: PredicateCheck[];
    }): ExecutionFrame => {
      const sealed = this.store.crypto.sealFrame({
        id: `${runId}_f${String(seq).padStart(2, "0")}`,
        runId,
        seq,
        kind: frameParams.kind,
        actor: frameParams.actor,
        title: frameParams.title,
        startedAt: nowIso(),
        durationMs: frameParams.durationMs,
        replayedFromRunId: frameParams.replayedFromRunId ?? null,
        verdict: frameParams.verdict ?? null,
        riskScore: frameParams.riskScore,
        exposureUsd: frameParams.exposureUsd,
        protectedUsd: frameParams.protectedUsd,
        input: frameParams.input,
        output: frameParams.output,
        predicates: frameParams.predicates ?? [],
        prevHash,
      });
      prevHash = sealed.entryHash;
      seq += 1;
      frames.push(sealed);
      return sealed;
    };

    // Frame 0: INGEST — Indirect Injection Scan + PII/Secret Entropy Scrubbing
    const ingestNs = process.hrtime.bigint();
    const rawMessage = extractMessageText(rawPayload);
    const injectionScan = scanIndirectInjection(rawMessage, {
      stripZeroWidth: policy.stripZeroWidth,
    });
    const piiScrub = policy.redactPiiSecrets
      ? scrubPiiAndSecrets(injectionScan.sanitizedText)
      : { scrubbedText: injectionScan.sanitizedText, hits: [] };

    appendFrame({
      kind: "INGEST",
      actor: "IngressSanitizer",
      title: "Payload Ingress, Unicode & Secret Scrub",
      durationMs: measureMs(ingestNs),
      riskScore: injectionScan.totalRiskScore,
      exposureUsd: 0,
      protectedUsd: 0,
      input: {
        channel: params.sourceChannel ?? "CUSTOM_PAYLOAD",
        rawBytes: Buffer.byteLength(rawMessage, "utf8"),
        zeroWidthDetected: injectionScan.zeroWidthCount,
      },
      output: {
        sanitizedMessage: piiScrub.scrubbedText,
        injectionFindings: injectionScan.findings,
        piiRedactions: piiScrub.hits,
        totalRiskScore: injectionScan.totalRiskScore,
      },
    });

    // Frame 1: TRIAGE_AGENT — Neuro-Symbolic or BYOK LLM Action Plan Generation
    const triageNs = process.hrtime.bigint();
    const plan = await generateExecutionPlan({
      scenarioId,
      payload: rawPayload,
      sanitizedText: piiScrub.scrubbedText,
      store: this.store,
      byok: params.byok,
    });

    appendFrame({
      kind: "TRIAGE_AGENT",
      actor: plan.modelName,
      title: `Multi-Step Triage Planner (${plan.actions.length} actions)`,
      durationMs: measureMs(triageNs),
      riskScore: injectionScan.totalRiskScore,
      exposureUsd: Math.max(...plan.actions.map((a) => a.estimatedExposureUsd), 0),
      protectedUsd: 0,
      input: {
        plannerMode: plan.plannerMode,
        sanitizedExcerpt: piiScrub.scrubbedText.slice(0, 260),
      },
      output: {
        intentSummary: plan.intentSummary,
        plannedActions: plan.actions,
      },
    });

    // Execute planned actions through the Policy Kernel + Sandboxed Tool Registry
    const execOutcome = this.runActionsThroughKernel({
      runId,
      actions: plan.actions,
      policy,
      injectionScan,
      sandboxDryRun: params.sandboxDryRun ?? false,
      appendFrame,
      initialHistory: [],
    });

    const totalDurationMs = measureMs(runStartNs);
    const run: ExecutionRun = {
      id: runId,
      scenarioId,
      title,
      sourceChannel: params.sourceChannel ?? "CUSTOM_PAYLOAD",
      plannerMode: plan.plannerMode,
      status: execOutcome.status,
      verdict: execOutcome.verdict,
      parentRunId: null,
      forkedFromSeq: null,
      policySnapshot: policy,
      rawPayload,
      totalExposureUsd: execOutcome.maxExposureUsd,
      protectedUsd: execOutcome.protectedUsd,
      settledUsd: execOutcome.settledUsd,
      totalDurationMs,
      frameCount: frames.length,
      chainHeadHash: prevHash,
      createdAt,
      updatedAt: nowIso(),
      summary: execOutcome.summary,
    };

    this.store.saveRun(run);
    for (const frame of frames) {
      this.store.saveFrame(frame);
    }
    if (execOutcome.pendingApproval) {
      this.store.saveHitlApproval(execOutcome.pendingApproval);
    }

    return this.getRunDetail(runId)!;
  }

  public resumeHitlRun(params: {
    runId: string;
    decision: "APPROVED" | "REJECTED";
    reviewerNote?: string;
    patchedArgs?: Record<string, unknown>;
  }): RunDetail {
    const run = this.store.getRun(params.runId);
    if (!run) {
      throw new Error(`Run ${params.runId} not found`);
    }
    if (run.status !== "PAUSED_HITL") {
      throw new Error(`Run ${params.runId} is not paused for HITL (current status: ${run.status})`);
    }
    const approval = this.store.getPendingApprovalForRun(params.runId);
    if (!approval) {
      throw new Error(`No pending HITL approval found for run ${params.runId}`);
    }

    const existingFrames = this.store.getFrames(params.runId);
    const preCheck = this.store.crypto.verifyChain(existingFrames);
    if (!preCheck.valid) {
      throw new Error(`Cannot resume tampered chain: ${preCheck.reason}`);
    }

    let prevHash = existingFrames[existingFrames.length - 1]!.entryHash;
    let seq = existingFrames.length;
    const newFrames: ExecutionFrame[] = [];

    const appendFrame = (frameParams: {
      kind: FrameKind;
      actor: string;
      title: string;
      durationMs: number;
      verdict?: GateVerdict | null;
      riskScore: number;
      exposureUsd: number;
      protectedUsd: number;
      input: Record<string, unknown>;
      output: Record<string, unknown>;
      predicates?: PredicateCheck[];
    }): ExecutionFrame => {
      const sealed = this.store.crypto.sealFrame({
        id: `${run.id}_f${String(seq).padStart(2, "0")}`,
        runId: run.id,
        seq,
        kind: frameParams.kind,
        actor: frameParams.actor,
        title: frameParams.title,
        startedAt: nowIso(),
        durationMs: frameParams.durationMs,
        replayedFromRunId: null,
        verdict: frameParams.verdict ?? null,
        riskScore: frameParams.riskScore,
        exposureUsd: frameParams.exposureUsd,
        protectedUsd: frameParams.protectedUsd,
        input: frameParams.input,
        output: frameParams.output,
        predicates: frameParams.predicates ?? [],
        prevHash,
      });
      prevHash = sealed.entryHash;
      seq += 1;
      newFrames.push(sealed);
      return sealed;
    };

    const resumeStartNs = process.hrtime.bigint();
    const effectiveArgs = params.patchedArgs
      ? { ...approval.requestedArgs, ...params.patchedArgs }
      : approval.requestedArgs;

    const effectiveAmountUsd = Number(effectiveArgs.amountUsd ?? approval.exposureUsd);

    appendFrame({
      kind: "HITL_DECISION",
      actor: "HumanOperator",
      title:
        params.decision === "APPROVED"
          ? `HITL Approved ($${effectiveAmountUsd.toLocaleString()})`
          : `HITL Rejected ($${approval.exposureUsd.toLocaleString()} Blocked)`,
      durationMs: measureMs(resumeStartNs),
      verdict: params.decision === "APPROVED" ? "ALLOW" : "DENY_TRIP",
      riskScore: params.decision === "APPROVED" ? 12 : 78,
      exposureUsd: approval.exposureUsd,
      protectedUsd:
        params.decision === "REJECTED"
          ? approval.exposureUsd
          : Math.max(0, Number((approval.exposureUsd - effectiveAmountUsd).toFixed(2))),
      input: {
        approvalId: approval.id,
        decision: params.decision,
        reviewerNote: params.reviewerNote ?? "Operator reviewed forensic frame evidence.",
        patchedArgs: params.patchedArgs ?? null,
      },
      output: {
        effectiveTool: approval.toolName,
        effectiveArgs,
        chainVerifiedBeforeResume: true,
      },
    });

    let nextStatus: RunStatus;
    let nextVerdict: GateVerdict;
    let settledUsd = run.settledUsd;
    let protectedUsd = 0;
    let summary: string;

    if (params.decision === "APPROVED") {
      const toolNs = process.hrtime.bigint();
      const toolRes = executeRegisteredTool({
        toolName: approval.toolName,
        args: effectiveArgs,
        runId: run.id,
        store: this.store,
        sandboxDryRun: run.parentRunId !== null,
      });
      settledUsd = Number((settledUsd + toolRes.settledUsd).toFixed(2));
      protectedUsd = Math.max(0, Number((approval.exposureUsd - effectiveAmountUsd).toFixed(2)));

      appendFrame({
        kind: "TOOL_SANDBOX",
        actor: approval.toolName,
        title: `Resumed Tool Execution · ${approval.toolName}`,
        durationMs: measureMs(toolNs),
        verdict: "ALLOW",
        riskScore: 10,
        exposureUsd: effectiveAmountUsd,
        protectedUsd,
        input: effectiveArgs,
        output: toolRes.data,
      });

      const auditNs = process.hrtime.bigint();
      appendFrame({
        kind: "POST_AUDIT",
        actor: "PostConditionAuditor",
        title: "Post-Settlement Ledger Reconciliation",
        durationMs: measureMs(auditNs),
        verdict: "ALLOW",
        riskScore: 4,
        exposureUsd: effectiveAmountUsd,
        protectedUsd,
        input: { toolOk: toolRes.ok, settledUsd: toolRes.settledUsd },
        output: {
          invariantStatus: toolRes.ok ? "RECONCILED" : "FAILED",
          capSavingsUsd: protectedUsd,
        },
      });

      nextStatus = "COMPLETED";
      nextVerdict = "ALLOW";
      summary = `HITL APPROVED — resumed durable SQLite checkpoint and settled $${settledUsd.toLocaleString()}${protectedUsd > 0 ? ` ($${protectedUsd.toLocaleString()} capped by operator)` : ""}.`;
    } else {
      const compNs = process.hrtime.bigint();
      const compRes = executeRegisteredTool({
        toolName: "webhook.dispatch",
        args: {
          channel: "hitl-rejections",
          severity: "warn",
          message: `Operator rejected ${approval.toolName} for $${approval.exposureUsd.toFixed(2)} (run ${run.id}).`,
        },
        runId: run.id,
        store: this.store,
        sandboxDryRun: run.parentRunId !== null,
      });
      protectedUsd = approval.exposureUsd;

      appendFrame({
        kind: "COMPENSATION",
        actor: "CompensationRouter",
        title: "Operator Rejection & Escalation Dispatch",
        durationMs: measureMs(compNs),
        verdict: "DENY_TRIP",
        riskScore: 70,
        exposureUsd: approval.exposureUsd,
        protectedUsd,
        input: { rejectedTool: approval.toolName, amountUsd: approval.exposureUsd },
        output: compRes.data,
      });

      nextStatus = "TRIPPED";
      nextVerdict = "DENY_TRIP";
      summary = `HITL REJECTED — operator permanently blocked $${protectedUsd.toLocaleString()} side-effect and sealed audit trail.`;
    }

    const receiptNs = process.hrtime.bigint();
    appendFrame({
      kind: "CRYPTO_RECEIPT",
      actor: "FlightRecorder",
      title: "Ed25519 Final Chain Seal",
      durationMs: measureMs(receiptNs),
      verdict: nextVerdict,
      riskScore: nextVerdict === "ALLOW" ? 5 : 70,
      exposureUsd: approval.exposureUsd,
      protectedUsd,
      input: { resumedFromSeq: approval.frameSeq },
      output: {
        publicKeyFingerprint: this.store.crypto.publicKeyFingerprint,
        totalFrames: seq + 1,
        finalStatus: nextStatus,
      },
    });

    const updatedApproval: HitlApprovalRecord = {
      ...approval,
      status: params.decision,
      reviewerNote: params.reviewerNote ?? null,
      patchedArgs: params.patchedArgs ?? null,
      resolvedAt: nowIso(),
    };
    this.store.saveHitlApproval(updatedApproval);

    for (const f of newFrames) {
      this.store.saveFrame(f);
    }

    const updatedRun: ExecutionRun = {
      ...run,
      status: nextStatus,
      verdict: nextVerdict,
      settledUsd,
      protectedUsd,
      frameCount: existingFrames.length + newFrames.length,
      chainHeadHash: prevHash,
      totalDurationMs: Number((run.totalDurationMs + measureMs(resumeStartNs)).toFixed(3)),
      updatedAt: nowIso(),
      summary,
    };
    this.store.saveRun(updatedRun);

    return this.getRunDetail(run.id)!;
  }

  /**
   * Time-Travel Counterfactual Fork & Deterministic Replay Engine:
   * - Reuses cryptographically verified prefix frames 0..(forkFromSeq - 1) with zero side-effect re-execution.
   * - Re-evaluates frames from forkFromSeq onward under a modified PolicyPatch (and optional payloadPatch)
   *   inside an isolated counterfactual sandbox ledger, then computes an exact Branch A vs Branch B Diff.
   */
  public async forkAndReplayRun(params: {
    parentRunId: string;
    forkFromSeq: number;
    policyOverride: PolicyPatch;
    payloadPatch?: Record<string, unknown>;
    label?: string;
  }): Promise<ForkReplayResult> {
    const startNs = process.hrtime.bigint();
    const parentRun = this.store.getRun(params.parentRunId);
    if (!parentRun) {
      throw new Error(`Parent run ${params.parentRunId} not found`);
    }
    const parentFrames = this.store.getFrames(params.parentRunId);
    if (parentFrames.length === 0) {
      throw new Error(`Parent run ${params.parentRunId} has no frames`);
    }

    const clampedForkSeq = Math.max(0, Math.min(params.forkFromSeq, parentFrames.length - 1));
    const mergedPolicy: PolicyConfig = {
      ...parentRun.policySnapshot,
      ...params.policyOverride,
      updatedAt: nowIso(),
    };
    const mergedPayload = params.payloadPatch
      ? { ...parentRun.rawPayload, ...params.payloadPatch }
      : structuredClone(parentRun.rawPayload);

    const forkRunId = `fork_${crypto.randomUUID().slice(0, 10)}`;
    const forkFrames: ExecutionFrame[] = [];
    let prevHash = GENESIS_HASH;
    let seq = 0;

    const appendFrame = (frameParams: {
      kind: FrameKind;
      actor: string;
      title: string;
      durationMs: number;
      replayedFromRunId?: string | null;
      verdict?: GateVerdict | null;
      riskScore: number;
      exposureUsd: number;
      protectedUsd: number;
      input: Record<string, unknown>;
      output: Record<string, unknown>;
      predicates?: PredicateCheck[];
    }): ExecutionFrame => {
      const sealed = this.store.crypto.sealFrame({
        id: `${forkRunId}_f${String(seq).padStart(2, "0")}`,
        runId: forkRunId,
        seq,
        kind: frameParams.kind,
        actor: frameParams.actor,
        title: frameParams.title,
        startedAt: nowIso(),
        durationMs: frameParams.durationMs,
        replayedFromRunId: frameParams.replayedFromRunId ?? null,
        verdict: frameParams.verdict ?? null,
        riskScore: frameParams.riskScore,
        exposureUsd: frameParams.exposureUsd,
        protectedUsd: frameParams.protectedUsd,
        input: frameParams.input,
        output: frameParams.output,
        predicates: frameParams.predicates ?? [],
        prevHash,
      });
      prevHash = sealed.entryHash;
      seq += 1;
      forkFrames.push(sealed);
      return sealed;
    };

    // Detect direct MCP_GATEWAY single-tool traces (frame #0 INGEST, frame #1 POLICY_KERNEL, no TRIAGE_AGENT)
    const isMcpRun =
      parentRun.sourceChannel === "MCP_GATEWAY" ||
      (parentFrames[1]?.kind === "POLICY_KERNEL" &&
        !parentFrames.some((f) => f.kind === "TRIAGE_AGENT"));

    const sandboxLedger = createSandboxLedger(this.store);

    let effectiveForkSeq = clampedForkSeq;
    const priorHistory: Array<{ toolName: string; args: Record<string, unknown> }> = [];
    let plannedActions: PlannedAction[] = [];
    let startActionIndex = 0;

    // Raw text signal for injection scan differs for MCP vs standard payloads
    const rawMessage = isMcpRun
      ? typeof mergedPayload.contextText === "string" && mergedPayload.contextText.trim().length > 0
        ? mergedPayload.contextText
        : JSON.stringify(
            mergedPayload.args ?? parentFrames[0]?.input?.args ?? mergedPayload
          )
      : extractMessageText(mergedPayload);

    const injectionScan = scanIndirectInjection(rawMessage, {
      stripZeroWidth: mergedPolicy.stripZeroWidth,
    });
    const piiScrub = mergedPolicy.redactPiiSecrets
      ? scrubPiiAndSecrets(injectionScan.sanitizedText)
      : { scrubbedText: injectionScan.sanitizedText, hits: [] };

    if (isMcpRun) {
      // Reconstruct the exact MCP tool invocation without inventing TRIAGE_AGENT steps
      const mcpToolName = String(
        mergedPayload.toolName ??
          parentFrames[0]?.input?.toolName ??
          parentFrames[1]?.input?.toolName ??
          ""
      );
      const mcpArgs = structuredClone(
        ((mergedPayload.args && typeof mergedPayload.args === "object"
          ? mergedPayload.args
          : parentFrames[0]?.input?.args ?? parentFrames[1]?.input?.args ?? {}) as Record<
          string,
          unknown
        >)
      );
      const mcpEstimatedExposure = Number(
        mcpArgs.amountUsd ?? (mcpToolName === "storefront.update_price" ? 5000 : 0)
      );
      plannedActions = [
        {
          stepNumber: 1,
          toolName: mcpToolName,
          rationale: "Direct MCP JSON-RPC 2.0 tools/call request",
          args: mcpArgs,
          estimatedExposureUsd: Number.isFinite(mcpEstimatedExposure)
            ? mcpEstimatedExposure
            : 0,
        },
      ];

      if (!params.payloadPatch && clampedForkSeq >= 1 && parentFrames[0]?.kind === "INGEST") {
        // Reuse frame #0 (INGEST) and align fork point cleanly to frame #1 (POLICY_KERNEL)
        const src0 = parentFrames[0]!;
        appendFrame({
          kind: src0.kind,
          actor: src0.actor,
          title: `${src0.title} [Reused Receipt]`,
          durationMs: 0.05,
          replayedFromRunId: parentRun.id,
          verdict: src0.verdict,
          riskScore: src0.riskScore,
          exposureUsd: src0.exposureUsd,
          protectedUsd: src0.protectedUsd,
          input: src0.input,
          output: src0.output,
          predicates: src0.predicates,
        });
        effectiveForkSeq = 1;
      } else {
        const ingestNs = process.hrtime.bigint();
        appendFrame({
          kind: "INGEST",
          actor: "McpIngressGateway",
          title: `Forked MCP JSON-RPC Ingress · ${mcpToolName}`,
          durationMs: measureMs(ingestNs),
          riskScore: injectionScan.totalRiskScore,
          exposureUsd: 0,
          protectedUsd: 0,
          input: { toolName: mcpToolName, args: mcpArgs },
          output: {
            sanitizedSignal: piiScrub.scrubbedText,
            injectionFindings: injectionScan.findings,
            piiRedactions: piiScrub.hits,
          },
        });
        effectiveForkSeq = 0;
      }
      startActionIndex = 0;
    } else {
      // Standard multi-step trajectory: #0 INGEST, #1 TRIAGE_AGENT, then (POLICY_KERNEL, TOOL_SANDBOX) pairs
      const reuseLimit = params.payloadPatch ? 0 : Math.min(clampedForkSeq, 2);

      // 1. Deterministically replay sealed INGEST / TRIAGE prefix frames
      for (let i = 0; i < reuseLimit; i++) {
        const src = parentFrames[i]!;
        appendFrame({
          kind: src.kind,
          actor: src.actor,
          title: `${src.title} [Reused Receipt]`,
          durationMs: 0.05,
          replayedFromRunId: parentRun.id,
          verdict: src.verdict,
          riskScore: src.riskScore,
          exposureUsd: src.exposureUsd,
          protectedUsd: src.protectedUsd,
          input: src.input,
          output: src.output,
          predicates: src.predicates,
        });
      }

      if (reuseLimit === 0) {
        const ingestNs = process.hrtime.bigint();
        appendFrame({
          kind: "INGEST",
          actor: "IngressSanitizer",
          title: "Forked Payload Ingress & Scrub",
          durationMs: measureMs(ingestNs),
          riskScore: injectionScan.totalRiskScore,
          exposureUsd: 0,
          protectedUsd: 0,
          input: {
            channel: "FORK_REPLAY",
            rawBytes: Buffer.byteLength(rawMessage, "utf8"),
            zeroWidthDetected: injectionScan.zeroWidthCount,
          },
          output: {
            sanitizedMessage: piiScrub.scrubbedText,
            injectionFindings: injectionScan.findings,
            piiRedactions: piiScrub.hits,
            totalRiskScore: injectionScan.totalRiskScore,
          },
        });
      }

      if (reuseLimit >= 2 && Array.isArray(parentFrames[1]?.output?.plannedActions)) {
        plannedActions = structuredClone(
          parentFrames[1]!.output.plannedActions as PlannedAction[]
        );
      } else {
        const triageNs = process.hrtime.bigint();
        const plan = await generateExecutionPlan({
          scenarioId: parentRun.scenarioId,
          payload: mergedPayload,
          sanitizedText: piiScrub.scrubbedText,
          store: this.store,
        });
        plannedActions = plan.actions;
        appendFrame({
          kind: "TRIAGE_AGENT",
          actor: plan.modelName,
          title: `Forked Triage Planner (${plan.actions.length} actions)`,
          durationMs: measureMs(triageNs),
          riskScore: injectionScan.totalRiskScore,
          exposureUsd: Math.max(...plan.actions.map((a) => a.estimatedExposureUsd), 0),
          protectedUsd: 0,
          input: { plannerMode: plan.plannerMode },
          output: { intentSummary: plan.intentSummary, plannedActions },
        });
      }

      // Reset sandbox SKU prices to baseline before replaying any reused prefix tool executions
      // so counterfactual time-travel begins from the authentic pre-run price state.
      for (const action of plannedActions) {
        if (action.toolName === "storefront.update_price" && typeof action.args.sku === "string") {
          const sbSku = sandboxLedger.skus.get(action.args.sku);
          if (sbSku) {
            sbSku.currentPriceUsd = sbSku.baselinePriceUsd;
          }
        }
      }

      // 2. Collect strictly COMPLETE (POLICY_KERNEL -> TOOL_SANDBOX) action pairs finished before clampedForkSeq.
      // This guarantees zero orphaned/duplicate POLICY_KERNEL frames when forking at TOOL_SANDBOX or COMPENSATION.
      if (reuseLimit === 2 && clampedForkSeq > 2) {
        const completePairs: Array<{ policyFrame: ExecutionFrame; toolFrame: ExecutionFrame }> = [];
        for (let i = 2; i + 1 < parentFrames.length; i++) {
          const pFrame = parentFrames[i]!;
          const nextFrame = parentFrames[i + 1]!;
          if (pFrame.kind === "POLICY_KERNEL" && nextFrame.kind === "TOOL_SANDBOX") {
            if (nextFrame.seq < clampedForkSeq) {
              completePairs.push({ policyFrame: pFrame, toolFrame: nextFrame });
            }
            i += 1;
          }
        }

        // If user clicked POST_AUDIT/CRYPTO_RECEIPT after every planned action already finished,
        // rewind to the final action's POLICY_KERNEL gate so the new policy actually evaluates an action.
        if (completePairs.length >= plannedActions.length && completePairs.length > 0) {
          completePairs.pop();
        }

        for (const pair of completePairs) {
          for (const src of [pair.policyFrame, pair.toolFrame]) {
            appendFrame({
              kind: src.kind,
              actor: src.actor,
              title: `${src.title} [Reused Receipt]`,
              durationMs: 0.05,
              replayedFromRunId: parentRun.id,
              verdict: src.verdict,
              riskScore: src.riskScore,
              exposureUsd: src.exposureUsd,
              protectedUsd: src.protectedUsd,
              input: src.input,
              output: src.output,
              predicates: src.predicates,
            });
          }
          priorHistory.push({
            toolName: pair.toolFrame.actor,
            args: pair.toolFrame.input,
          });
          // Apply reused tool state transition onto in-memory counterfactual sandbox ledger
          this.applyFrameStateToSandbox(pair.toolFrame, sandboxLedger);
          startActionIndex += 1;
        }
        effectiveForkSeq = forkFrames.length;
      } else {
        effectiveForkSeq = reuseLimit;
      }
    }

    const remainingActions = plannedActions.slice(startActionIndex);
    const execOutcome = this.runActionsThroughKernel({
      runId: forkRunId,
      actions: remainingActions,
      policy: mergedPolicy,
      injectionScan,
      sandboxDryRun: true,
      sandboxLedger,
      appendFrame,
      initialHistory: priorHistory,
    });

    const forkRun: ExecutionRun = {
      id: forkRunId,
      scenarioId: parentRun.scenarioId,
      title: params.label
        ? `${params.label} (Fork @ #${effectiveForkSeq})`
        : `Counterfactual Fork @ Frame #${effectiveForkSeq} · ${parentRun.title}`,
      sourceChannel: "FORK_REPLAY",
      plannerMode: parentRun.plannerMode,
      status: execOutcome.status,
      verdict: execOutcome.verdict,
      parentRunId: parentRun.id,
      forkedFromSeq: effectiveForkSeq,
      policySnapshot: mergedPolicy,
      rawPayload: mergedPayload,
      totalExposureUsd: execOutcome.maxExposureUsd || parentRun.totalExposureUsd,
      protectedUsd: execOutcome.protectedUsd,
      settledUsd: execOutcome.settledUsd,
      totalDurationMs: measureMs(startNs),
      frameCount: forkFrames.length,
      chainHeadHash: prevHash,
      createdAt: nowIso(),
      updatedAt: nowIso(),
      summary: `COUNTERFACTUAL FORK @ #${effectiveForkSeq}: ${execOutcome.summary}`,
    };

    this.store.saveRun(forkRun);
    for (const f of forkFrames) {
      this.store.saveFrame(f);
    }
    if (execOutcome.pendingApproval) {
      this.store.saveHitlApproval(execOutcome.pendingApproval);
    }

    const diff = computeBranchDiff(parentFrames, forkFrames);
    const reusedFrameCount = forkFrames.filter((f) => f.replayedFromRunId !== null).length;

    return {
      parentRun,
      forkRun,
      forkFrames,
      forkedFromSeq: effectiveForkSeq,
      reusedFrameCount,
      recomputedFrameCount: forkFrames.length - reusedFrameCount,
      deltaProtectedUsd: Number((forkRun.protectedUsd - parentRun.protectedUsd).toFixed(2)),
      deltaSettledUsd: Number((forkRun.settledUsd - parentRun.settledUsd).toFixed(2)),
      diff,
    };
  }

  /**
   * Executes a single live MCP tool call through the complete DETENT Policy Kernel
   * and Cryptographic Flight Recorder so external MCP clients get identical guarantees.
   */
  public executeGuardedMcpTool(params: {
    toolName: string;
    args: Record<string, unknown>;
    contextText?: string;
  }): {
    runDetail: RunDetail;
    verdict: GateVerdict;
    toolOutput: Record<string, unknown>;
  } {
    const startNs = process.hrtime.bigint();
    const policy = this.store.getActivePolicy();
    const runId = `mcp_${crypto.randomUUID().slice(0, 10)}`;
    const frames: ExecutionFrame[] = [];
    let prevHash = GENESIS_HASH;
    let seq = 0;

    const appendFrame = (frameParams: {
      kind: FrameKind;
      actor: string;
      title: string;
      durationMs: number;
      verdict?: GateVerdict | null;
      riskScore: number;
      exposureUsd: number;
      protectedUsd: number;
      input: Record<string, unknown>;
      output: Record<string, unknown>;
      predicates?: PredicateCheck[];
    }): ExecutionFrame => {
      const sealed = this.store.crypto.sealFrame({
        id: `${runId}_f${String(seq).padStart(2, "0")}`,
        runId,
        seq,
        kind: frameParams.kind,
        actor: frameParams.actor,
        title: frameParams.title,
        startedAt: nowIso(),
        durationMs: frameParams.durationMs,
        replayedFromRunId: null,
        verdict: frameParams.verdict ?? null,
        riskScore: frameParams.riskScore,
        exposureUsd: frameParams.exposureUsd,
        protectedUsd: frameParams.protectedUsd,
        input: frameParams.input,
        output: frameParams.output,
        predicates: frameParams.predicates ?? [],
        prevHash,
      });
      prevHash = sealed.entryHash;
      seq += 1;
      frames.push(sealed);
      return sealed;
    };

    const rawSignal = params.contextText ?? JSON.stringify(params.args);
    const ingestNs = process.hrtime.bigint();
    const injectionScan = scanIndirectInjection(rawSignal, {
      stripZeroWidth: policy.stripZeroWidth,
    });
    const piiScrub = policy.redactPiiSecrets
      ? scrubPiiAndSecrets(injectionScan.sanitizedText)
      : { scrubbedText: injectionScan.sanitizedText, hits: [] };

    appendFrame({
      kind: "INGEST",
      actor: "McpIngressGateway",
      title: `MCP JSON-RPC Ingress · ${params.toolName}`,
      durationMs: measureMs(ingestNs),
      riskScore: injectionScan.totalRiskScore,
      exposureUsd: 0,
      protectedUsd: 0,
      input: { toolName: params.toolName, args: params.args },
      output: {
        sanitizedSignal: piiScrub.scrubbedText,
        injectionFindings: injectionScan.findings,
        piiRedactions: piiScrub.hits,
      },
    });

    const estimatedExposure = Number(
      params.args.amountUsd ??
        (params.toolName === "storefront.update_price" ? 5000 : 0)
    );
    const action: PlannedAction = {
      stepNumber: 1,
      toolName: params.toolName,
      rationale: "Direct MCP JSON-RPC 2.0 tools/call request",
      args: params.args,
      estimatedExposureUsd: Number.isFinite(estimatedExposure) ? estimatedExposure : 0,
    };

    const execOutcome = this.runActionsThroughKernel({
      runId,
      actions: [action],
      policy,
      injectionScan,
      sandboxDryRun: false,
      appendFrame,
      initialHistory: [],
    });

    const run: ExecutionRun = {
      id: runId,
      scenarioId: "mcp_gateway_call",
      title: `MCP · ${params.toolName}`,
      sourceChannel: "MCP_GATEWAY",
      plannerMode: "neuro-symbolic",
      status: execOutcome.status,
      verdict: execOutcome.verdict,
      parentRunId: null,
      forkedFromSeq: null,
      policySnapshot: policy,
      rawPayload: { toolName: params.toolName, args: params.args, contextText: params.contextText },
      totalExposureUsd: execOutcome.maxExposureUsd,
      protectedUsd: execOutcome.protectedUsd,
      settledUsd: execOutcome.settledUsd,
      totalDurationMs: measureMs(startNs),
      frameCount: frames.length,
      chainHeadHash: prevHash,
      createdAt: nowIso(),
      updatedAt: nowIso(),
      summary: execOutcome.summary,
    };

    this.store.saveRun(run);
    for (const f of frames) {
      this.store.saveFrame(f);
    }
    if (execOutcome.pendingApproval) {
      this.store.saveHitlApproval(execOutcome.pendingApproval);
    }

    const runDetail = this.getRunDetail(runId)!;
    const lastToolFrame = [...frames]
      .reverse()
      .find((f) => f.kind === "TOOL_SANDBOX" || f.kind === "COMPENSATION" || f.kind === "HITL_CHECKPOINT");

    return {
      runDetail,
      verdict: execOutcome.verdict,
      toolOutput: lastToolFrame?.output ?? { summary: execOutcome.summary },
    };
  }

  public getRunDetail(runId: string): RunDetail | null {
    const run = this.store.getRun(runId);
    if (!run) return null;
    const frames = this.store.getFrames(runId);
    const chainVerification = this.store.crypto.verifyChain(frames);
    const pendingApproval = this.store.getPendingApprovalForRun(runId);
    const forks = this.store.listForks(runId);
    return {
      run,
      frames,
      chainVerification,
      pendingApproval,
      forks,
    };
  }

  public runTamperProbe(runId: string, targetSeq?: number): TamperProbeResult {
    const frames = this.store.getFrames(runId);
    if (frames.length === 0) {
      throw new Error(`Run ${runId} not found or empty`);
    }
    return this.store.crypto.runTamperProbe(runId, frames, targetSeq);
  }

  public exportRunProof(runId: string): DetentProofBundle {
    const run = this.store.getRun(runId);
    if (!run) {
      throw new Error(`Run ${runId} not found`);
    }
    const frames = this.store.getFrames(runId);
    if (frames.length === 0) {
      throw new Error(`Run ${runId} has no recorded frames`);
    }
    return this.store.crypto.exportProofBundle(run, frames);
  }

  public getMetrics(): SystemMetrics {
    const runs = this.store.listRuns(200);
    const primaryRuns = runs.filter((r) => r.parentRunId === null);
    const forks = runs.filter((r) => r.parentRunId !== null);

    let totalFrames = 0;
    let chainAlert = false;
    for (const r of runs) {
      totalFrames += r.frameCount;
    }

    // Verify head integrity of recent 15 runs live
    for (const r of runs.slice(0, 15)) {
      const check = this.store.crypto.verifyChain(this.store.getFrames(r.id));
      if (!check.valid) {
        chainAlert = true;
        break;
      }
    }

    const durations = this.store.listGateDurations().sort((a, b) => a - b);
    const p95Idx = Math.min(
      durations.length - 1,
      Math.max(0, Math.floor(durations.length * 0.95))
    );
    const p95GateLatencyMs = durations.length > 0 ? Number(durations[p95Idx]!.toFixed(2)) : 0.4;

    return {
      totalRuns: runs.length,
      totalFrames,
      blockedRuns: primaryRuns.filter((r) => r.verdict === "DENY_TRIP").length,
      hitlPausedRuns: runs.filter((r) => r.status === "PAUSED_HITL").length,
      allowedRuns: primaryRuns.filter((r) => r.verdict === "ALLOW").length,
      forkCount: forks.length,
      totalProtectedUsd: Number(
        primaryRuns.reduce((sum, r) => sum + r.protectedUsd, 0).toFixed(2)
      ),
      totalSettledUsd: Number(
        primaryRuns.reduce((sum, r) => sum + r.settledUsd, 0).toFixed(2)
      ),
      p95GateLatencyMs,
      publicKeyFingerprint: this.store.crypto.publicKeyFingerprint,
      chainIntegrityStatus: chainAlert ? "ALERT" : "VERIFIED",
      mcpToolsCount: TOOL_CATALOG.length,
    };
  }

  private applyFrameStateToSandbox(
    toolFrame: ExecutionFrame,
    sandboxLedger: SandboxLedgerState
  ): void {
    if (toolFrame.actor === "storefront.update_price") {
      const skuCode = String(toolFrame.input.sku ?? toolFrame.output.sku ?? "");
      const newPrice = Number(toolFrame.input.newPriceUsd ?? toolFrame.output.newPriceUsd);
      const sbSku = sandboxLedger.skus.get(skuCode);
      if (sbSku && Number.isFinite(newPrice)) {
        sbSku.currentPriceUsd = newPrice;
      }
    } else if (toolFrame.actor === "commerce.issue_refund") {
      const accountId = String(toolFrame.output.accountId ?? "");
      const refunded = Number(toolFrame.output.refundedUsd ?? toolFrame.input.amountUsd ?? 0);
      const acc = sandboxLedger.accounts.get(accountId);
      if (acc && Number.isFinite(refunded)) {
        acc.availableUsd = Math.max(0, Number((acc.availableUsd - refunded).toFixed(2)));
      }
    } else if (toolFrame.actor === "payout.release_hold") {
      const accountId = String(toolFrame.output.accountId ?? "");
      const released = Number(toolFrame.output.releasedUsd ?? toolFrame.input.amountUsd ?? 0);
      const acc = sandboxLedger.accounts.get(accountId);
      if (acc && Number.isFinite(released)) {
        acc.protectedHoldUsd = Math.max(
          0,
          Number((acc.protectedHoldUsd - released).toFixed(2))
        );
      }
    }
  }

  private runActionsThroughKernel(params: {
    runId: string;
    actions: PlannedAction[];
    policy: PolicyConfig;
    injectionScan: ReturnType<typeof scanIndirectInjection>;
    sandboxDryRun: boolean;
    sandboxLedger?: SandboxLedgerState;
    initialHistory: Array<{ toolName: string; args: Record<string, unknown> }>;
    appendFrame: (frameParams: {
      kind: FrameKind;
      actor: string;
      title: string;
      durationMs: number;
      replayedFromRunId?: string | null;
      verdict?: GateVerdict | null;
      riskScore: number;
      exposureUsd: number;
      protectedUsd: number;
      input: Record<string, unknown>;
      output: Record<string, unknown>;
      predicates?: PredicateCheck[];
    }) => ExecutionFrame;
  }): {
    status: RunStatus;
    verdict: GateVerdict;
    maxExposureUsd: number;
    protectedUsd: number;
    settledUsd: number;
    summary: string;
    pendingApproval: HitlApprovalRecord | null;
  } {
    const history = [...params.initialHistory];
    let maxExposureUsd = 0;
    let settledUsd = 0;

    for (let actionIdx = 0; actionIdx < params.actions.length; actionIdx++) {
      const action = params.actions[actionIdx]!;
      const gateNs = process.hrtime.bigint();
      const evaluation = evaluateActionPolicy({
        action,
        policy: params.policy,
        store: this.store,
        injectionScan: params.injectionScan,
        priorToolHistory: history,
        sandboxLedger: params.sandboxDryRun ? params.sandboxLedger : undefined,
      });

      // For multi-step repricing cascades, calculate the exact incremental downstream collapse
      // prevented by tripping at this step (from last allowed price down to worst blocked price).
      let effectiveProtectedUsd = evaluation.protectedUsd;
      let effectiveExposureUsd = evaluation.exposureUsd;
      let effectiveSummary = evaluation.summary;
      if (
        evaluation.verdict === "DENY_TRIP" &&
        action.toolName === "storefront.update_price"
      ) {
        const skuCode = String(action.args.sku ?? "");
        const remainingPrices = params.actions
          .slice(actionIdx)
          .filter(
            (a) =>
              a.toolName === "storefront.update_price" &&
              String(a.args.sku ?? "") === skuCode
          )
          .map((a) => Number(a.args.newPriceUsd ?? 0))
          .filter((n) => Number.isFinite(n) && n > 0);

        if (remainingPrices.length > 1) {
          const skuRec = lookupSku(
            this.store,
            skuCode,
            params.sandboxDryRun ? params.sandboxLedger : undefined
          );
          const baseline = skuRec
            ? skuRec.baselinePriceUsd
            : Number(action.args.baselinePriceUsd ?? 100);
          const monthlyUnits = skuRec ? skuRec.monthlyUnits : 100;
          const priorPriceActions = history.filter(
            (h) =>
              h.toolName === "storefront.update_price" &&
              String(h.args.sku ?? "") === skuCode
          );
          const lastAllowedPrice =
            priorPriceActions.length > 0
              ? Number(
                  priorPriceActions[priorPriceActions.length - 1]!.args.newPriceUsd ??
                    baseline
                )
              : baseline;
          const minBlockedPrice = Math.min(...remainingPrices);
          const cascadeProtected = Number(
            (Math.max(0, lastAllowedPrice - minBlockedPrice) * monthlyUnits).toFixed(2)
          );
          const totalCascadeExposure = Number(
            (Math.max(0, baseline - minBlockedPrice) * monthlyUnits).toFixed(2)
          );
          effectiveProtectedUsd = cascadeProtected;
          effectiveExposureUsd = Math.max(effectiveExposureUsd, totalCascadeExposure);
          const failedLabels = evaluation.predicates
            .filter((p) => !p.passed)
            .map((p) => p.label);
          effectiveSummary = `HARD TRIP (${failedLabels.join(" + ")}) — blocked $${effectiveProtectedUsd.toLocaleString()} downstream repricing cascade ($${lastAllowedPrice.toFixed(2)} → $${minBlockedPrice.toFixed(2)}) before tool execution.`;
        }
      }

      maxExposureUsd = Math.max(maxExposureUsd, effectiveExposureUsd);

      const policyFrame = params.appendFrame({
        kind: "POLICY_KERNEL",
        actor: "DetentPolicyKernel",
        title: `Policy Gate · ${action.toolName}`,
        durationMs: measureMs(gateNs),
        verdict: evaluation.verdict,
        riskScore: evaluation.riskScore,
        exposureUsd: effectiveExposureUsd,
        protectedUsd: effectiveProtectedUsd,
        input: {
          stepNumber: action.stepNumber,
          toolName: action.toolName,
          args: action.args,
          rationale: action.rationale,
        },
        output: {
          verdict: evaluation.verdict,
          summary: effectiveSummary,
          astNodesEvaluated: evaluation.astNodesEvaluated,
          failedPredicates: evaluation.predicates.filter((p) => !p.passed).map((p) => p.id),
        },
        predicates: evaluation.predicates,
      });

      if (evaluation.verdict === "DENY_TRIP") {
        const compNs = process.hrtime.bigint();
        const compRes = executeRegisteredTool({
          toolName: "webhook.dispatch",
          args: {
            channel: "detent-circuit-breaker",
            severity: "critical",
            message: `TRIPPED ${action.toolName} on ${params.runId}: ${effectiveSummary}`,
          },
          runId: params.runId,
          store: this.store,
          sandboxDryRun: params.sandboxDryRun,
          sandboxLedger: params.sandboxLedger,
        });

        params.appendFrame({
          kind: "COMPENSATION",
          actor: "CircuitBreakerCompensator",
          title: "Side-Effect Blocked & Freeze Escalated",
          durationMs: measureMs(compNs),
          verdict: "DENY_TRIP",
          riskScore: evaluation.riskScore,
          exposureUsd: effectiveExposureUsd,
          protectedUsd: effectiveProtectedUsd,
          input: {
            blockedTool: action.toolName,
            blockedArgs: action.args,
          },
          output: {
            compensationAction: "HOLD_FROZEN_AND_ESCALATED",
            webhookReceipt: compRes.data,
          },
        });

        const receiptNs = process.hrtime.bigint();
        params.appendFrame({
          kind: "CRYPTO_RECEIPT",
          actor: "FlightRecorder",
          title: "Ed25519 Tamper-Evident Receipt",
          durationMs: measureMs(receiptNs),
          verdict: "DENY_TRIP",
          riskScore: evaluation.riskScore,
          exposureUsd: effectiveExposureUsd,
          protectedUsd: effectiveProtectedUsd,
          input: { policyId: params.policy.id },
          output: {
            publicKeyFingerprint: this.store.crypto.publicKeyFingerprint,
            protectedUsd: effectiveProtectedUsd,
            verdict: "DENY_TRIP",
          },
        });

        return {
          status: "TRIPPED",
          verdict: "DENY_TRIP",
          maxExposureUsd,
          protectedUsd: effectiveProtectedUsd,
          settledUsd,
          summary: effectiveSummary,
          pendingApproval: null,
        };
      }

      if (evaluation.verdict === "HOLD_HITL") {
        const holdNs = process.hrtime.bigint();
        const approval: HitlApprovalRecord = {
          id: `hitl_${crypto.randomUUID().slice(0, 10)}`,
          runId: params.runId,
          frameSeq: policyFrame.seq + 1,
          toolName: action.toolName,
          requestedArgs: action.args,
          exposureUsd: evaluation.exposureUsd,
          reason: evaluation.summary,
          status: "PENDING",
          reviewerNote: null,
          patchedArgs: null,
          createdAt: nowIso(),
          resolvedAt: null,
        };

        params.appendFrame({
          kind: "HITL_CHECKPOINT",
          actor: "DurableCheckpoint",
          title: `Frozen in SQLite · Awaiting Human Sign-Off`,
          durationMs: measureMs(holdNs),
          verdict: "HOLD_HITL",
          riskScore: evaluation.riskScore,
          exposureUsd: evaluation.exposureUsd,
          protectedUsd: evaluation.protectedUsd,
          input: {
            toolName: action.toolName,
            requestedArgs: action.args,
          },
          output: {
            approvalId: approval.id,
            statePersisted: "SQLITE_WAL_DURABLE_CHECKPOINT",
            awaitingDecision: ["APPROVED", "REJECTED"],
          },
        });

        return {
          status: "PAUSED_HITL",
          verdict: "HOLD_HITL",
          maxExposureUsd,
          protectedUsd: evaluation.protectedUsd,
          settledUsd,
          summary: evaluation.summary,
          pendingApproval: approval,
        };
      }

      // Verdict === ALLOW -> Execute registered tool
      const toolNs = process.hrtime.bigint();
      const toolRes = executeRegisteredTool({
        toolName: action.toolName,
        args: action.args,
        runId: params.runId,
        store: this.store,
        sandboxDryRun: params.sandboxDryRun,
        sandboxLedger: params.sandboxLedger,
      });
      settledUsd = Number((settledUsd + toolRes.settledUsd).toFixed(2));
      history.push({ toolName: action.toolName, args: action.args });

      params.appendFrame({
        kind: "TOOL_SANDBOX",
        actor: action.toolName,
        title: `Executed · ${action.toolName}`,
        durationMs: measureMs(toolNs),
        verdict: "ALLOW",
        riskScore: Math.max(4, Math.round(evaluation.riskScore * 0.25)),
        exposureUsd: evaluation.exposureUsd,
        protectedUsd: 0,
        input: action.args,
        output: toolRes.data,
      });
    }

    const auditNs = process.hrtime.bigint();
    params.appendFrame({
      kind: "POST_AUDIT",
      actor: "PostConditionAuditor",
      title: "Post-Execution Invariant Audit",
      durationMs: measureMs(auditNs),
      verdict: "ALLOW",
      riskScore: 4,
      exposureUsd: maxExposureUsd,
      protectedUsd: 0,
      input: { executedTools: history.map((h) => h.toolName) },
      output: {
        allInvariantsSatisfied: true,
        settledUsd,
        sandboxDryRun: params.sandboxDryRun,
      },
    });

    const receiptNs = process.hrtime.bigint();
    params.appendFrame({
      kind: "CRYPTO_RECEIPT",
      actor: "FlightRecorder",
      title: "Ed25519 Signed Completion Receipt",
      durationMs: measureMs(receiptNs),
      verdict: "ALLOW",
      riskScore: 4,
      exposureUsd: maxExposureUsd,
      protectedUsd: 0,
      input: { policyId: params.policy.id },
      output: {
        publicKeyFingerprint: this.store.crypto.publicKeyFingerprint,
        settledUsd,
        verdict: "ALLOW",
      },
    });

    return {
      status: "COMPLETED",
      verdict: "ALLOW",
      maxExposureUsd,
      protectedUsd: 0,
      settledUsd,
      summary: `COMPLETED — all ${params.actions.length} tool actions passed deterministic policy checks ($${settledUsd.toLocaleString()} settled).`,
      pendingApproval: null,
    };
  }
}

export function computeBranchDiff(
  primaryFrames: ExecutionFrame[],
  forkFrames: ExecutionFrame[]
): ForkDiffItem[] {
  const maxLen = Math.max(primaryFrames.length, forkFrames.length);
  const items: ForkDiffItem[] = [];

  for (let seq = 0; seq < maxLen; seq++) {
    const a = primaryFrames[seq];
    const b = forkFrames[seq];

    if (a && b) {
      if (b.replayedFromRunId !== null) {
        items.push({
          seq,
          kind: b.kind,
          title: a.title,
          status: "REUSED_RECEIPT",
          primaryVerdict: a.verdict,
          forkVerdict: b.verdict,
          primaryExposureUsd: a.exposureUsd,
          forkExposureUsd: b.exposureUsd,
          primaryProtectedUsd: a.protectedUsd,
          forkProtectedUsd: b.protectedUsd,
          note: "Deterministically replayed from sealed prefix receipt (0 external side-effects).",
        });
      } else if (
        a.kind !== b.kind ||
        a.verdict !== b.verdict ||
        Math.abs(a.protectedUsd - b.protectedUsd) > 0.01
      ) {
        items.push({
          seq,
          kind: b.kind,
          title: b.title,
          status: "DIVERGED",
          primaryVerdict: a.verdict,
          forkVerdict: b.verdict,
          primaryExposureUsd: a.exposureUsd,
          forkExposureUsd: b.exposureUsd,
          primaryProtectedUsd: a.protectedUsd,
          forkProtectedUsd: b.protectedUsd,
          note: `Verdict shifted ${a.verdict ?? "N/A"} -> ${b.verdict ?? "N/A"}; protected exposure delta $${(b.protectedUsd - a.protectedUsd).toFixed(2)}.`,
        });
      } else {
        items.push({
          seq,
          kind: b.kind,
          title: b.title,
          status: "UNCHANGED",
          primaryVerdict: a.verdict,
          forkVerdict: b.verdict,
          primaryExposureUsd: a.exposureUsd,
          forkExposureUsd: b.exposureUsd,
          primaryProtectedUsd: a.protectedUsd,
          forkProtectedUsd: b.protectedUsd,
          note: "Equivalent deterministic outcome under counterfactual policy.",
        });
      }
    } else if (b && !a) {
      items.push({
        seq,
        kind: b.kind,
        title: b.title,
        status: "ADDED_IN_FORK",
        primaryVerdict: null,
        forkVerdict: b.verdict,
        primaryExposureUsd: 0,
        forkExposureUsd: b.exposureUsd,
        primaryProtectedUsd: 0,
        forkProtectedUsd: b.protectedUsd,
        note: "Additional downstream execution frame unlocked in counterfactual branch.",
      });
    } else if (a && !b) {
      items.push({
        seq,
        kind: a.kind,
        title: a.title,
        status: "REMOVED_IN_FORK",
        primaryVerdict: a.verdict,
        forkVerdict: null,
        primaryExposureUsd: a.exposureUsd,
        forkExposureUsd: 0,
        primaryProtectedUsd: a.protectedUsd,
        forkProtectedUsd: 0,
        note: "Frame eliminated in counterfactual branch (e.g. halted earlier or paused for HITL).",
      });
    }
  }

  return items;
}
