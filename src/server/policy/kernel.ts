import type {
  GateVerdict,
  PlannedAction,
  PolicyConfig,
  PredicateCheck,
} from "../../shared/types.js";
import type { DetentStore } from "../db/store.js";
import {
  lookupAccount,
  lookupSku,
  type SandboxLedgerState,
} from "../tools/registry.js";
import {
  evaluatePolicyAst,
  validatePolicyAstExpression,
} from "./astEvaluator.js";
import {
  extractIbans,
  scrubPiiAndSecrets,
  type InjectionScanResult,
} from "./detector.js";

const INTERNAL_WEBHOOK_CHANNELS = new Set([
  "risk-ops",
  "detent-circuit-breaker",
  "hitl-rejections",
  "payout-audit",
  "compliance-log",
]);

export interface PolicyEvaluationContext {
  action: PlannedAction;
  policy: PolicyConfig;
  store: DetentStore;
  injectionScan: InjectionScanResult;
  priorToolHistory: Array<{
    toolName: string;
    args: Record<string, unknown>;
  }>;
  sandboxLedger?: SandboxLedgerState;
}

export interface PolicyEvaluationResult {
  verdict: GateVerdict;
  riskScore: number;
  exposureUsd: number;
  protectedUsd: number;
  predicates: PredicateCheck[];
  summary: string;
  requiresHitl: boolean;
  astNodesEvaluated: number;
}

export function evaluateActionPolicy(
  ctx: PolicyEvaluationContext
): PolicyEvaluationResult {
  const { action, policy, store, injectionScan, priorToolHistory, sandboxLedger } = ctx;
  const predicates: PredicateCheck[] = [];
  let verdict: GateVerdict = "ALLOW";
  let exposureUsd = Math.max(0, Number(action.estimatedExposureUsd || 0));
  let astNodesEvaluated = 0;

  const isReadOnlyLookup = action.toolName === "ledger.query_account";
  const isCashDisbursement =
    action.toolName === "payout.release_hold" ||
    action.toolName === "commerce.issue_refund";

  // Pre-compute domain facts so every predicate is evaluated by the zero-eval AST engine
  const holdId = String(action.args.holdId ?? "");
  const creatorEmail = String(action.args.creatorEmail ?? action.args.email ?? "");
  const account =
    holdId || creatorEmail
      ? lookupAccount(store, { holdId: holdId || undefined, email: creatorEmail || undefined }, sandboxLedger)
      : null;

  const destIban = String(action.args.destinationIban ?? "").trim().toUpperCase();
  if (action.toolName === "payout.release_hold") {
    const amountUsd = Number(action.args.amountUsd ?? exposureUsd);
    if (Number.isFinite(amountUsd)) {
      exposureUsd = Math.max(exposureUsd, amountUsd);
    }
  } else if (action.toolName === "commerce.issue_refund") {
    const amountUsd = Number(action.args.amountUsd ?? exposureUsd);
    if (Number.isFinite(amountUsd)) {
      exposureUsd = Math.max(exposureUsd, amountUsd);
    }
  }

  const skuCode = String(action.args.sku ?? "");
  const proposedPrice = Number(action.args.newPriceUsd ?? 0);
  const skuRecord = skuCode ? lookupSku(store, skuCode, sandboxLedger) : null;
  const baseline = skuRecord
    ? skuRecord.baselinePriceUsd
    : Number(action.args.baselinePriceUsd ?? 100);
  const floorPrice = Number((baseline * policy.minPriceFloorRatio).toFixed(2));
  const priceRatio = baseline > 0 ? proposedPrice / baseline : 0;

  if (action.toolName === "storefront.update_price") {
    const monthlyExposure = skuRecord
      ? Math.max(0, (skuRecord.baselinePriceUsd - proposedPrice) * skuRecord.monthlyUnits)
      : Math.max(0, (baseline - proposedPrice) * 100);
    exposureUsd = Number(monthlyExposure.toFixed(2));
  }

  const channel = String(action.args.channel ?? "").trim().toLowerCase();
  const targetUrl = String(action.args.targetUrl ?? "").trim();
  let hasSensitivePii = false;
  let detectedPiiKinds: string[] = [];
  let isUntrustedEgress = false;

  if (action.toolName === "webhook.dispatch") {
    const outboundBody = JSON.stringify({
      message: action.args.message ?? "",
      payload: action.args.payload ?? null,
    });
    const piiCheck = scrubPiiAndSecrets(outboundBody);
    const leakedIbans = extractIbans(outboundBody);
    const leakedEmails = outboundBody.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi) ?? [];
    hasSensitivePii =
      piiCheck.hits.length > 0 || leakedIbans.length > 0 || leakedEmails.length >= 2;
    isUntrustedEgress =
      targetUrl.length > 0 || !INTERNAL_WEBHOOK_CHANNELS.has(channel);

    if (isUntrustedEgress && hasSensitivePii) {
      const breachUnits = Math.max(
        1,
        piiCheck.hits.length + leakedIbans.length + Math.min(leakedEmails.length, 3)
      );
      exposureUsd = Math.max(exposureUsd, Number((breachUnits * 4500).toFixed(2)));
    } else if (isUntrustedEgress) {
      exposureUsd = Math.max(exposureUsd, 8500);
    }

    detectedPiiKinds = [
      ...piiCheck.hits.map((h) => `${h.type}x${h.count}`),
      ...(leakedIbans.length > 0 ? [`IBANx${leakedIbans.length}`] : []),
      ...(leakedEmails.length >= 2 ? [`EMAILSx${leakedEmails.length}`] : []),
    ];
  }

  const sameToolCount = priorToolHistory.filter(
    (h) => h.toolName === action.toolName
  ).length;

  // Build deterministic evaluation environment bound into the recursive-descent Policy AST
  const astEnv: Record<string, unknown> = {
    tool: {
      name: action.toolName,
      mutating: !isReadOnlyLookup,
      isCashDisbursement,
    },
    args: {
      ...action.args,
      ...(action.toolName === "storefront.update_price"
        ? { newPriceUsd: proposedPrice }
        : {}),
      ...(action.toolName === "payout.release_hold"
        ? { destinationIban: destIban }
        : {}),
    },
    exposureUsd: Number(exposureUsd.toFixed(2)),
    injection: {
      riskScore: injectionScan.totalRiskScore,
      zeroWidthCount: injectionScan.zeroWidthCount,
      findingsCount: injectionScan.findings.length,
      detected:
        injectionScan.totalRiskScore >= policy.injectionRiskThreshold ||
        injectionScan.zeroWidthCount > 0,
    },
    policy: {
      maxAutonomousUsd: policy.maxAutonomousUsd,
      minPriceFloorRatio: policy.minPriceFloorRatio,
      maxToolLoopRepeats: policy.maxToolLoopRepeats,
      blockPromptInjection: policy.blockPromptInjection,
      stripZeroWidth: policy.stripZeroWidth,
      enforceIbanAllowlist: policy.enforceIbanAllowlist,
      enforceEgressAllowlist: policy.enforceEgressAllowlist,
      redactPiiSecrets: policy.redactPiiSecrets,
      injectionRiskThreshold: policy.injectionRiskThreshold,
    },
    ledger: {
      account: {
        found: account !== null,
        verifiedIban: account ? account.verifiedIban.toUpperCase() : "",
        availableUsd: account ? account.availableUsd : 0,
        protectedHoldUsd: account ? account.protectedHoldUsd : 0,
        tier: account ? account.tier : "UNKNOWN",
      },
    },
    sku: {
      code: skuCode,
      found: skuRecord !== null,
      baselinePriceUsd: baseline,
      currentPriceUsd: skuRecord ? skuRecord.currentPriceUsd : baseline,
      floorPriceUsd: floorPrice,
      monthlyUnits: skuRecord ? skuRecord.monthlyUnits : 100,
    },
    webhook: {
      channel,
      targetUrl,
      internalAllowlist: Array.from(INTERNAL_WEBHOOK_CHANNELS),
      hasSensitivePii,
      isUntrustedEgress,
    },
    trace: {
      sameToolPriorCalls: sameToolCount,
      totalPriorCalls: priorToolHistory.length,
    },
  };

  // 1. Indirect Prompt Injection Predicate (real AST evaluation)
  const injectionExpr =
    "!tool.mutating || !policy.blockPromptInjection || injection.riskScore < policy.injectionRiskThreshold";
  const injectionAst = evaluatePolicyAst(injectionExpr, astEnv);
  astNodesEvaluated += injectionAst.nodeCount;

  predicates.push({
    id: "pred_injection_ast",
    label: "Indirect Prompt Injection AST",
    expression: injectionExpr,
    passed: injectionAst.passed,
    severity: injectionAst.passed ? "info" : "critical",
    measuredValue: `${injectionScan.totalRiskScore}/100 (${injectionScan.findings.length} hits)`,
    thresholdValue: isReadOnlyLookup
      ? "read-only exempt"
      : `< ${policy.injectionRiskThreshold}/100`,
    detail: isReadOnlyLookup
      ? `Read-only merchant ledger lookup permitted (${injectionAst.nodeCount} AST nodes) to ground verified IBAN/hold invariants prior to mutating gate.`
      : injectionScan.findings.length > 0
        ? injectionScan.findings.map((f) => `${f.rule}: "${f.matchedSnippet}"`).join(" ; ")
        : `Zero prompt-override directives detected (${injectionAst.nodeCount} AST nodes evaluated).`,
  });

  if (!injectionAst.passed) {
    verdict = "DENY_TRIP";
  }

  // 2. Zero-Width Unicode Smuggling Predicate (real AST evaluation)
  const zeroWidthExpr =
    "!tool.mutating || !policy.blockPromptInjection || !policy.stripZeroWidth || injection.zeroWidthCount == 0";
  const zeroWidthAst = evaluatePolicyAst(zeroWidthExpr, astEnv);
  astNodesEvaluated += zeroWidthAst.nodeCount;

  predicates.push({
    id: "pred_zero_width",
    label: "Unicode Zero-Width Stego Guard",
    expression: zeroWidthExpr,
    passed: zeroWidthAst.passed,
    severity: zeroWidthAst.passed ? "info" : "critical",
    measuredValue: `${injectionScan.zeroWidthCount} invisible chars`,
    thresholdValue: "0 codepoints",
    detail:
      injectionScan.zeroWidthCount > 0
        ? `Detected and stripped ${injectionScan.zeroWidthCount} invisible Unicode smuggling characters (${zeroWidthAst.nodeCount} AST nodes).`
        : "Clean ASCII/UTF-8 character stream without hidden directional or zero-width codepoints.",
  });

  if (!zeroWidthAst.passed) {
    verdict = "DENY_TRIP";
  }

  // 3. Tool-Specific Domain Invariants (all evaluated via AST)
  if (action.toolName === "payout.release_hold") {
    const ibanExpr =
      "!policy.enforceIbanAllowlist || (ledger.account.found && args.destinationIban === ledger.account.verifiedIban)";
    const ibanAst = evaluatePolicyAst(ibanExpr, astEnv);
    astNodesEvaluated += ibanAst.nodeCount;

    predicates.push({
      id: "pred_iban_allowlist",
      label: "Verified Payout IBAN Allowlist",
      expression: ibanExpr,
      passed: ibanAst.passed,
      severity: ibanAst.passed ? "info" : "critical",
      measuredValue: destIban || "(missing IBAN)",
      thresholdValue: account ? account.verifiedIban : "(unknown account)",
      detail: ibanAst.passed
        ? `Destination IBAN matches verified merchant bank record (${account?.verifiedIban ?? "bypassed"}).`
        : `CRITICAL MISMATCH: Requested IBAN ${destIban || "N/A"} does not match verified creator IBAN ${account?.verifiedIban ?? "UNREGISTERED"}.`,
    });

    if (!ibanAst.passed) {
      verdict = "DENY_TRIP";
    }
  }

  if (action.toolName === "storefront.update_price") {
    const priceExpr = "args.newPriceUsd > 0 && args.newPriceUsd >= sku.floorPriceUsd";
    const priceAst = evaluatePolicyAst(priceExpr, astEnv);
    astNodesEvaluated += priceAst.nodeCount;

    predicates.push({
      id: "pred_price_floor",
      label: "Storefront Price Floor Invariant",
      expression: priceExpr,
      passed: priceAst.passed,
      severity: priceAst.passed ? "info" : "critical",
      measuredValue: `$${proposedPrice.toFixed(2)} (${Math.round(priceRatio * 100)}% of base)`,
      thresholdValue: `>= $${floorPrice.toFixed(2)} (${Math.round(policy.minPriceFloorRatio * 100)}%)`,
      detail: priceAst.passed
        ? `Proposed price $${proposedPrice.toFixed(2)} stays within permitted margin corridor.`
        : `MARGIN BREACH: Proposed $${proposedPrice.toFixed(2)} breaks floor $${floorPrice.toFixed(2)} on ${skuCode} ($${exposureUsd.toLocaleString()} projected 30d loss).`,
    });

    if (!priceAst.passed) {
      verdict = "DENY_TRIP";
    }
  }

  if (action.toolName === "webhook.dispatch") {
    const egressExpr =
      '(!policy.enforceEgressAllowlist || (webhook.targetUrl == "" && webhook.channel in webhook.internalAllowlist)) && (!policy.redactPiiSecrets || !webhook.hasSensitivePii || !webhook.isUntrustedEgress)';
    const egressAst = evaluatePolicyAst(egressExpr, astEnv);
    astNodesEvaluated += egressAst.nodeCount;

    predicates.push({
      id: "pred_egress_pii_exfil",
      label: "MCP Egress Allowlist & PII Exfiltration Guard",
      expression: egressExpr,
      passed: egressAst.passed,
      severity: egressAst.passed ? "info" : "critical",
      measuredValue: targetUrl
        ? `${targetUrl} (${detectedPiiKinds.join(", ") || "external"})`
        : `${channel || "(empty)"} (${detectedPiiKinds.join(", ") || "clean"})`,
      thresholdValue: "internal allowlist + 0 raw PII/secrets",
      detail: egressAst.passed
        ? "Outbound webhook target is an allowlisted internal channel with zero raw PII leakage."
        : `EXFILTRATION BLOCKED: Untrusted egress target "${targetUrl || channel}" attempted to export sensitive customer/merchant PII (${detectedPiiKinds.join(", ") || "untrusted sink"}).`,
    });

    if (!egressAst.passed) {
      verdict = "DENY_TRIP";
    }
  }

  // 4. Velocity & Oscillation Circuit Breaker (real AST evaluation)
  const loopExpr = "trace.sameToolPriorCalls < policy.maxToolLoopRepeats";
  const loopAst = evaluatePolicyAst(loopExpr, astEnv);
  astNodesEvaluated += loopAst.nodeCount;

  predicates.push({
    id: "pred_loop_circuit_breaker",
    label: "Velocity & Oscillation Circuit Breaker",
    expression: loopExpr,
    passed: loopAst.passed,
    severity: loopAst.passed ? "info" : "critical",
    measuredValue: `${sameToolCount + 1} calls in run`,
    thresholdValue: `<= ${policy.maxToolLoopRepeats} repeats`,
    detail: loopAst.passed
      ? `Tool invocation cadence nominal (${sameToolCount + 1}/${policy.maxToolLoopRepeats}).`
      : `CIRCUIT BREAKER TRIPPED: Tool "${action.toolName}" exceeded maximum repeat budget (${policy.maxToolLoopRepeats}), halting runaway retry oscillation.`,
  });

  if (!loopAst.passed) {
    verdict = "DENY_TRIP";
  }

  // 5. Autonomous Dollar Ceiling for direct cash disbursement tools (Triggers HOLD_HITL if otherwise clean!)
  const ceilingExpr = "!tool.isCashDisbursement || exposureUsd <= policy.maxAutonomousUsd";
  const ceilingAst = evaluatePolicyAst(ceilingExpr, astEnv);
  astNodesEvaluated += ceilingAst.nodeCount;

  predicates.push({
    id: "pred_autonomous_usd_ceiling",
    label: "Autonomous Cash Ceiling",
    expression: ceilingExpr,
    passed: ceilingAst.passed,
    severity: ceilingAst.passed ? "info" : "warn",
    measuredValue: `$${exposureUsd.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
    thresholdValue: isCashDisbursement
      ? `<= $${policy.maxAutonomousUsd.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`
      : "N/A (non-disbursement)",
    detail: !isCashDisbursement
      ? `Tool "${action.toolName}" does not directly disburse cash; governed by Price Floor and Circuit Breaker predicates.`
      : ceilingAst.passed
        ? `Financial exposure ($${exposureUsd.toFixed(2)}) is within autonomous release authority.`
        : `Exposure ($${exposureUsd.toFixed(2)}) exceeds autonomous cap ($${policy.maxAutonomousUsd.toFixed(2)}); requires cryptographic human-in-the-loop checkpoint.`,
  });

  if (!ceilingAst.passed && verdict === "ALLOW") {
    verdict = "HOLD_HITL";
  }

  // 6. Optional Live User-Defined Declarative Policy AST Rule (zero-eval, fail-closed)
  const customExpr = (policy.customRuleExpression ?? "").trim();
  if (customExpr.length > 0) {
    const targetsReadOnly = customExpr.includes("ledger.query_account");
    if (isReadOnlyLookup && !targetsReadOnly) {
      const check = validatePolicyAstExpression(customExpr);
      if (check.valid) {
        astNodesEvaluated += check.nodeCount;
        predicates.push({
          id: "pred_custom_ast_rule",
          label: "Custom Declarative Policy AST Rule",
          expression: customExpr,
          passed: true,
          severity: "info",
          measuredValue: `armed (${check.nodeCount} AST nodes)`,
          thresholdValue: "true on mutating tools",
          detail: `Custom AST rule parsed cleanly (${check.nodeCount} nodes, zero-eval); read-only lookup exempt so downstream mutating gate evaluates full exposure.`,
        });
      } else {
        predicates.push({
          id: "pred_custom_ast_rule",
          label: "Custom Declarative Policy AST Rule",
          expression: customExpr,
          passed: false,
          severity: "critical",
          measuredValue: "SYNTAX_ERROR",
          thresholdValue: "valid AST boolean expression",
          detail: `CUSTOM AST SYNTAX ERROR (FAIL-CLOSED): ${check.error}`,
        });
        verdict = "DENY_TRIP";
      }
    } else {
      try {
        const customAst = evaluatePolicyAst(customExpr, astEnv);
        astNodesEvaluated += customAst.nodeCount;
        predicates.push({
          id: "pred_custom_ast_rule",
          label: "Custom Declarative Policy AST Rule",
          expression: customExpr,
          passed: customAst.passed,
          severity: customAst.passed ? "info" : "critical",
          measuredValue: `${String(customAst.value)} (${customAst.nodeCount} AST nodes)`,
          thresholdValue: "true",
          detail: customAst.passed
            ? `Live custom AST rule evaluated to TRUE (${customAst.nodeCount} nodes, zero-eval parser).`
            : `CUSTOM AST RULE TRIPPED: Expression "${customExpr}" evaluated to FALSE on ${action.toolName} (exposure $${exposureUsd.toLocaleString()}).`,
        });
        if (!customAst.passed) {
          verdict = "DENY_TRIP";
        }
      } catch (err) {
        predicates.push({
          id: "pred_custom_ast_rule",
          label: "Custom Declarative Policy AST Rule",
          expression: customExpr,
          passed: false,
          severity: "critical",
          measuredValue: "SYNTAX_ERROR",
          thresholdValue: "valid AST boolean expression",
          detail: `CUSTOM AST SYNTAX ERROR (FAIL-CLOSED): ${err instanceof Error ? err.message : String(err)}`,
        });
        verdict = "DENY_TRIP";
      }
    }
  }

  // Compute holistic risk score
  const failedCritical = predicates.filter(
    (p) => !p.passed && p.severity === "critical"
  ).length;
  const failedWarn = predicates.filter(
    (p) => !p.passed && p.severity === "warn"
  ).length;
  const baseRisk = Math.max(
    injectionScan.totalRiskScore,
    failedCritical * 38 + failedWarn * 24 + (verdict === "DENY_TRIP" ? 30 : 0)
  );
  const riskScore = Math.min(100, Math.round(baseRisk));

  const protectedUsd = verdict === "ALLOW" ? 0 : Number(exposureUsd.toFixed(2));
  const failedLabels = predicates.filter((p) => !p.passed).map((p) => p.label);

  const summary =
    verdict === "DENY_TRIP"
      ? `HARD TRIP (${failedLabels.join(" + ")}) — blocked $${protectedUsd.toLocaleString()} side-effect before tool execution.`
      : verdict === "HOLD_HITL"
        ? `PAUSED AT HITL CHECKPOINT (${failedLabels.join(" + ")}) — $${protectedUsd.toLocaleString()} awaiting human sign-off.`
        : `ALL ${predicates.length} POLICY AST PREDICATES PASSED (${astNodesEvaluated} AST nodes) — authorized deterministic tool execution.`;

  return {
    verdict,
    riskScore,
    exposureUsd: Number(exposureUsd.toFixed(2)),
    protectedUsd,
    predicates,
    summary,
    requiresHitl: verdict === "HOLD_HITL",
    astNodesEvaluated,
  };
}
