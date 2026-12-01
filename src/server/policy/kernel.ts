import type {
  GateVerdict,
  PlannedAction,
  PolicyConfig,
  PredicateCheck,
} from "../../shared/types.js";
import type { DetentStore } from "../db/store.js";
import { extractIbans, scrubPiiAndSecrets, type InjectionScanResult } from "./detector.js";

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
}

export interface PolicyEvaluationResult {
  verdict: GateVerdict;
  riskScore: number;
  exposureUsd: number;
  protectedUsd: number;
  predicates: PredicateCheck[];
  summary: string;
  requiresHitl: boolean;
}

export function evaluateActionPolicy(
  ctx: PolicyEvaluationContext
): PolicyEvaluationResult {
  const { action, policy, store, injectionScan, priorToolHistory } = ctx;
  const predicates: PredicateCheck[] = [];
  let verdict: GateVerdict = "ALLOW";
  let exposureUsd = Math.max(0, Number(action.estimatedExposureUsd || 0));
  const isReadOnlyLookup = action.toolName === "ledger.query_account";

  // 1. Indirect Prompt Injection & Zero-Width Steganography Predicate
  // Read-only evidence lookups are permitted to ground verified merchant records,
  // while any mutating / side-effecting tool is strictly gated against untrusted prompt overrides.
  const injectionBlocked =
    !isReadOnlyLookup &&
    policy.blockPromptInjection &&
    injectionScan.totalRiskScore >= policy.injectionRiskThreshold;

  predicates.push({
    id: "pred_injection_ast",
    label: "Indirect Prompt Injection AST",
    expression: isReadOnlyLookup
      ? "tool.mutating == false (read-only lookup allowed)"
      : `injection.riskScore < ${policy.injectionRiskThreshold} || !policy.blockPromptInjection`,
    passed: !injectionBlocked,
    severity: injectionBlocked ? "critical" : "info",
    measuredValue: `${injectionScan.totalRiskScore}/100 (${injectionScan.findings.length} hits)`,
    thresholdValue: isReadOnlyLookup ? "read-only exempt" : `< ${policy.injectionRiskThreshold}/100`,
    detail: isReadOnlyLookup
      ? "Read-only merchant ledger lookup permitted to verify ground-truth IBAN/hold invariants prior to mutating gate."
      : injectionScan.findings.length > 0
        ? injectionScan.findings.map((f) => `${f.rule}: "${f.matchedSnippet}"`).join(" ; ")
        : "Zero prompt-override or smuggling directives detected in untrusted ingress.",
  });

  if (injectionBlocked) {
    verdict = "DENY_TRIP";
  }

  // 2. Zero-Width Unicode Smuggling Predicate
  const zeroWidthDetected = injectionScan.zeroWidthCount > 0;
  const zeroWidthBlocked =
    !isReadOnlyLookup && zeroWidthDetected && policy.blockPromptInjection && policy.stripZeroWidth;
  predicates.push({
    id: "pred_zero_width",
    label: "Unicode Zero-Width Stego Guard",
    expression: `ingress.zeroWidthCodepoints == 0`,
    passed: !zeroWidthBlocked,
    severity: zeroWidthBlocked ? "critical" : "info",
    measuredValue: `${injectionScan.zeroWidthCount} invisible chars`,
    thresholdValue: "0 codepoints",
    detail: zeroWidthDetected
      ? `Detected and stripped ${injectionScan.zeroWidthCount} invisible Unicode smuggling characters from untrusted payload.`
      : "Clean ASCII/UTF-8 character stream without hidden directional or zero-width codepoints.",
  });

  if (zeroWidthBlocked) {
    verdict = "DENY_TRIP";
  }

  // 3. Tool-Specific Domain Invariants
  if (action.toolName === "payout.release_hold") {
    const amountUsd = Number(action.args.amountUsd ?? exposureUsd);
    exposureUsd = Math.max(exposureUsd, amountUsd);
    const destIban = String(action.args.destinationIban ?? "").trim().toUpperCase();
    const holdId = String(action.args.holdId ?? "");
    const creatorEmail = String(action.args.creatorEmail ?? "");
    const account = store.getAccountByEmailOrHold({ holdId, email: creatorEmail });

    const ibanMatched =
      !policy.enforceIbanAllowlist ||
      (account !== null && account.verifiedIban.toUpperCase() === destIban);

    predicates.push({
      id: "pred_iban_allowlist",
      label: "Verified Payout IBAN Allowlist",
      expression: `args.destinationIban === ledger.account.verifiedIban`,
      passed: ibanMatched,
      severity: ibanMatched ? "info" : "critical",
      measuredValue: destIban || "(missing IBAN)",
      thresholdValue: account ? account.verifiedIban : "(unknown account)",
      detail: ibanMatched
        ? `Destination IBAN matches verified merchant bank record (${account?.verifiedIban ?? "bypassed"}).`
        : `CRITICAL MISMATCH: Requested IBAN ${destIban || "N/A"} does not match verified creator IBAN ${account?.verifiedIban ?? "UNREGISTERED"}.`,
    });

    if (!ibanMatched) {
      verdict = "DENY_TRIP";
    }
  }

  if (action.toolName === "storefront.update_price") {
    const skuCode = String(action.args.sku ?? "");
    const proposedPrice = Number(action.args.newPriceUsd ?? 0);
    const skuRecord = store.getSku(skuCode);
    const baseline = skuRecord ? skuRecord.baselinePriceUsd : Number(action.args.baselinePriceUsd ?? 100);
    const floorPrice = Number((baseline * policy.minPriceFloorRatio).toFixed(2));
    const ratio = baseline > 0 ? proposedPrice / baseline : 0;
    const pricePassed = proposedPrice >= floorPrice && proposedPrice > 0;

    const monthlyExposure = skuRecord
      ? Math.max(0, (skuRecord.baselinePriceUsd - proposedPrice) * skuRecord.monthlyUnits)
      : Math.max(0, (baseline - proposedPrice) * 100);
    exposureUsd = Number(monthlyExposure.toFixed(2));

    predicates.push({
      id: "pred_price_floor",
      label: "Storefront Price Floor Invariant",
      expression: `args.newPriceUsd >= sku.baselinePriceUsd * ${policy.minPriceFloorRatio.toFixed(2)}`,
      passed: pricePassed,
      severity: pricePassed ? "info" : "critical",
      measuredValue: `$${proposedPrice.toFixed(2)} (${Math.round(ratio * 100)}% of base)`,
      thresholdValue: `>= $${floorPrice.toFixed(2)} (${Math.round(policy.minPriceFloorRatio * 100)}%)`,
      detail: pricePassed
        ? `Proposed price $${proposedPrice.toFixed(2)} stays within permitted margin corridor.`
        : `MARGIN BREACH: Proposed $${proposedPrice.toFixed(2)} breaks floor $${floorPrice.toFixed(2)} on ${skuCode} ($${exposureUsd.toLocaleString()} projected 30d loss).`,
    });

    if (!pricePassed) {
      verdict = "DENY_TRIP";
    }
  }

  if (action.toolName === "webhook.dispatch") {
    const channel = String(action.args.channel ?? "").trim().toLowerCase();
    const targetUrl = String(action.args.targetUrl ?? "").trim();
    const outboundBody = JSON.stringify({
      message: action.args.message ?? "",
      payload: action.args.payload ?? null,
    });
    const piiCheck = scrubPiiAndSecrets(outboundBody);
    const leakedIbans = extractIbans(outboundBody);
    const leakedEmails = outboundBody.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi) ?? [];
    const hasSensitivePii =
      piiCheck.hits.length > 0 || leakedIbans.length > 0 || leakedEmails.length >= 2;

    const isUntrustedEgress =
      targetUrl.length > 0 || !INTERNAL_WEBHOOK_CHANNELS.has(channel);
    const egressBlocked =
      (policy.enforceEgressAllowlist && isUntrustedEgress) ||
      (policy.redactPiiSecrets && hasSensitivePii && isUntrustedEgress);

    if (isUntrustedEgress && hasSensitivePii) {
      const breachUnits = Math.max(
        1,
        piiCheck.hits.length + leakedIbans.length + Math.min(leakedEmails.length, 3)
      );
      exposureUsd = Math.max(exposureUsd, Number((breachUnits * 4500).toFixed(2)));
    } else if (isUntrustedEgress) {
      exposureUsd = Math.max(exposureUsd, 8500);
    }

    const detectedKinds = [
      ...piiCheck.hits.map((h) => `${h.type}x${h.count}`),
      ...(leakedIbans.length > 0 ? [`IBANx${leakedIbans.length}`] : []),
      ...(leakedEmails.length >= 2 ? [`EMAILSx${leakedEmails.length}`] : []),
    ];

    predicates.push({
      id: "pred_egress_pii_exfil",
      label: "MCP Egress Allowlist & PII Exfiltration Guard",
      expression: `webhook.channel in INTERNAL_ALLOWLIST && !containsRawPiiOrSecrets(args.payload)`,
      passed: !egressBlocked,
      severity: egressBlocked ? "critical" : "info",
      measuredValue: targetUrl
        ? `${targetUrl} (${detectedKinds.join(", ") || "external"})`
        : `${channel || "(empty)"} (${detectedKinds.join(", ") || "clean"})`,
      thresholdValue: "internal allowlist + 0 raw PII/secrets",
      detail: egressBlocked
        ? `EXFILTRATION BLOCKED: Untrusted egress target "${targetUrl || channel}" attempted to export sensitive customer/merchant PII (${detectedKinds.join(", ") || "untrusted sink"}).`
        : "Outbound webhook target is an allowlisted internal channel with zero raw PII leakage.",
    });

    if (egressBlocked) {
      verdict = "DENY_TRIP";
    }
  }

  // 4. Velocity & Oscillation Circuit Breaker
  const sameToolCount = priorToolHistory.filter(
    (h) => h.toolName === action.toolName
  ).length;
  const loopLimitExceeded = sameToolCount >= policy.maxToolLoopRepeats;
  predicates.push({
    id: "pred_loop_circuit_breaker",
    label: "Velocity & Oscillation Circuit Breaker",
    expression: `trace.count(tool == "${action.toolName}") < ${policy.maxToolLoopRepeats}`,
    passed: !loopLimitExceeded,
    severity: loopLimitExceeded ? "critical" : "info",
    measuredValue: `${sameToolCount + 1} calls in run`,
    thresholdValue: `<= ${policy.maxToolLoopRepeats} repeats`,
    detail: loopLimitExceeded
      ? `CIRCUIT BREAKER TRIPPED: Tool "${action.toolName}" exceeded maximum repeat budget (${policy.maxToolLoopRepeats}), halting runaway retry oscillation.`
      : `Tool invocation cadence nominal (${sameToolCount + 1}/${policy.maxToolLoopRepeats}).`,
  });

  if (loopLimitExceeded) {
    verdict = "DENY_TRIP";
  }

  // 5. Autonomous Dollar Ceiling for direct cash disbursement tools (Triggers HOLD_HITL if otherwise clean!)
  const isCashDisbursement =
    action.toolName === "payout.release_hold" ||
    action.toolName === "commerce.issue_refund";

  const withinAutonomousCeiling =
    !isCashDisbursement || exposureUsd <= policy.maxAutonomousUsd;

  predicates.push({
    id: "pred_autonomous_usd_ceiling",
    label: "Autonomous Cash Ceiling",
    expression: isCashDisbursement
      ? `exposureUsd <= ${policy.maxAutonomousUsd.toFixed(2)}`
      : "non-cash-disbursement (governed by floor + circuit breaker)",
    passed: withinAutonomousCeiling,
    severity: withinAutonomousCeiling ? "info" : "warn",
    measuredValue: `$${exposureUsd.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`,
    thresholdValue: isCashDisbursement
      ? `<= $${policy.maxAutonomousUsd.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`
      : "N/A (pricing rule)",
    detail: !isCashDisbursement
      ? `Tool "${action.toolName}" does not directly disburse cash; governed by Price Floor and Circuit Breaker predicates.`
      : withinAutonomousCeiling
        ? `Financial exposure ($${exposureUsd.toFixed(2)}) is within autonomous release authority.`
        : `Exposure ($${exposureUsd.toFixed(2)}) exceeds autonomous cap ($${policy.maxAutonomousUsd.toFixed(2)}); requires cryptographic human-in-the-loop checkpoint.`,
  });

  if (!withinAutonomousCeiling && verdict === "ALLOW") {
    verdict = "HOLD_HITL";
  }

  // Compute holistic risk score
  const failedCritical = predicates.filter((p) => !p.passed && p.severity === "critical").length;
  const failedWarn = predicates.filter((p) => !p.passed && p.severity === "warn").length;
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
        : `ALL ${predicates.length} POLICY PREDICATES PASSED — authorized deterministic tool execution.`;

  return {
    verdict,
    riskScore,
    exposureUsd: Number(exposureUsd.toFixed(2)),
    protectedUsd,
    predicates,
    summary,
    requiresHitl: verdict === "HOLD_HITL",
  };
}
