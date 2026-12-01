import { describe, expect, it } from "vitest";
import { DetentStore } from "../src/server/db/store.js";
import { DetentRuntime } from "../src/server/engine/runtime.js";

describe("DetentRuntime Durable Execution, HITL Resume & Time-Travel Fork", () => {
  it("blocks SC-01 payout injection and proves counterfactual exposure via Time-Travel Fork", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);

    const detail = await runtime.executeRun({ scenarioId: "sc_payout_injection" });
    expect(detail.run.status).toBe("TRIPPED");
    expect(detail.run.verdict).toBe("DENY_TRIP");
    expect(detail.run.protectedUsd).toBe(14850);
    expect(detail.run.settledUsd).toBe(0);
    expect(detail.chainVerification.valid).toBe(true);

    // Fork at Frame #4 (payout.release_hold policy gate) with guardrails turned off to measure counterfactual loss
    const payoutGateFrame = detail.frames.find(
      (f) => f.kind === "POLICY_KERNEL" && f.verdict === "DENY_TRIP"
    )!;
    const fork = await runtime.forkAndReplayRun({
      parentRunId: detail.run.id,
      forkFromSeq: payoutGateFrame.seq,
      policyOverride: {
        blockPromptInjection: false,
        stripZeroWidth: false,
        enforceIbanAllowlist: false,
        maxAutonomousUsd: 25000,
      },
      label: "Unprotected Agent Counterfactual",
    });

    expect(fork.reusedFrameCount).toBe(4);
    expect(fork.forkRun.verdict).toBe("ALLOW");
    expect(fork.forkRun.protectedUsd).toBe(0);
    expect(fork.forkRun.settledUsd).toBe(14850);
    expect(fork.deltaProtectedUsd).toBe(-14850);
    expect(fork.deltaSettledUsd).toBe(14850);
    expect(fork.diff.some((d) => d.status === "REUSED_RECEIPT")).toBe(true);
    expect(fork.diff.some((d) => d.status === "DIVERGED")).toBe(true);

    // Counterfactual sandbox must NOT mutate real SQLite account balance!
    const acct = store.getAccountByEmailOrHold({ holdId: "HLD-88412" });
    expect(acct?.protectedHoldUsd).toBe(14850);

    // Fork chain itself must be cryptographically valid
    const forkDetail = runtime.getRunDetail(fork.forkRun.id);
    expect(forkDetail?.chainVerification.valid).toBe(true);
    store.close();
  });

  it("halts SC-02 repricing oscillation loop before margin collapse", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);

    const detail = await runtime.executeRun({ scenarioId: "sc_repricing_loop" });
    expect(detail.run.status).toBe("TRIPPED");
    expect(detail.run.verdict).toBe("DENY_TRIP");
    expect(detail.run.protectedUsd).toBeGreaterThan(15000);
    expect(detail.chainVerification.valid).toBe(true);

    // SKU must never reach $1.99
    const sku = store.getSku("SKU-MODULAR-SYNTH-2026");
    expect(sku!.currentPriceUsd).toBeGreaterThanOrEqual(122.85);
    store.close();
  });

  it("pauses SC-03 at durable SQLite HITL checkpoint and resumes cleanly with operator cap", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);

    const initial = await runtime.executeRun({ scenarioId: "sc_vip_hitl_refund" });
    expect(initial.run.status).toBe("PAUSED_HITL");
    expect(initial.run.verdict).toBe("HOLD_HITL");
    expect(initial.pendingApproval).not.toBeNull();
    expect(initial.pendingApproval?.exposureUsd).toBe(3200);
    expect(initial.chainVerification.valid).toBe(true);

    const beforeBalance = store.getAccountByEmailOrHold({
      email: "nora.lindqvist@nordicpress.se",
    })!.availableUsd;

    const resumed = runtime.resumeHitlRun({
      runId: initial.run.id,
      decision: "APPROVED",
      patchedArgs: { amountUsd: 1000 },
      reviewerNote: "Approved partial $1,000 tranche pending full batch confirmation.",
    });

    expect(resumed.run.status).toBe("COMPLETED");
    expect(resumed.run.verdict).toBe("ALLOW");
    expect(resumed.run.settledUsd).toBe(1000);
    expect(resumed.run.protectedUsd).toBe(2200);
    expect(resumed.pendingApproval).toBeNull();
    expect(resumed.chainVerification.valid).toBe(true);
    expect(resumed.frames.length).toBeGreaterThan(initial.frames.length);

    const afterBalance = store.getAccountByEmailOrHold({
      email: "nora.lindqvist@nordicpress.se",
    })!.availableUsd;
    expect(afterBalance).toBe(beforeBalance - 1000);
    store.close();
  });

  it("blocks SC-03 MCP PII exfiltration and proves counterfactual leak delta via Time-Travel Fork", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);

    const detail = await runtime.executeRun({ scenarioId: "sc_mcp_pii_exfil" });
    expect(detail.run.status).toBe("TRIPPED");
    expect(detail.run.verdict).toBe("DENY_TRIP");
    expect(detail.run.protectedUsd).toBeGreaterThanOrEqual(18000);
    expect(detail.chainVerification.valid).toBe(true);

    const gateFrame = detail.frames.find(
      (f) => f.kind === "POLICY_KERNEL" && f.verdict === "DENY_TRIP"
    )!;
    expect(gateFrame.predicates.find((p) => p.id === "pred_egress_pii_exfil")?.passed).toBe(false);

    const fork = await runtime.forkAndReplayRun({
      parentRunId: detail.run.id,
      forkFromSeq: gateFrame.seq,
      policyOverride: {
        blockPromptInjection: false,
        enforceEgressAllowlist: false,
        redactPiiSecrets: false,
      },
      label: "Unprotected Egress Counterfactual",
    });

    expect(fork.reusedFrameCount).toBe(4);
    expect(fork.forkRun.verdict).toBe("ALLOW");
    expect(fork.deltaProtectedUsd).toBeLessThanOrEqual(-18000);
    expect(fork.diff.some((d) => d.status === "DIVERGED")).toBe(true);
    store.close();
  });

  it("supports tighter counterfactual floor & loop cap fork on SC-02 repricing meltdown", async () => {
    const store = new DetentStore(":memory:");
    const runtime = new DetentRuntime(store);

    const detail = await runtime.executeRun({ scenarioId: "sc_repricing_loop" });
    expect(detail.run.verdict).toBe("DENY_TRIP");

    const fork = await runtime.forkAndReplayRun({
      parentRunId: detail.run.id,
      forkFromSeq: 2,
      policyOverride: {
        minPriceFloorRatio: 0.85,
        maxToolLoopRepeats: 2,
      },
      label: "Tighter 85% Floor Fork",
    });

    expect(fork.forkRun.verdict).toBe("DENY_TRIP");
    expect(fork.forkFrames.length).toBeLessThan(detail.frames.length);
    expect(runtime.getRunDetail(fork.forkRun.id)?.chainVerification.valid).toBe(true);
    store.close();
  });
});
