export type GateVerdict = "ALLOW" | "HOLD_HITL" | "DENY_TRIP";

export type FrameKind =
  | "INGEST"
  | "TRIAGE_AGENT"
  | "POLICY_KERNEL"
  | "TOOL_SANDBOX"
  | "POST_AUDIT"
  | "COMPENSATION"
  | "HITL_CHECKPOINT"
  | "HITL_DECISION"
  | "CRYPTO_RECEIPT";

export type RunStatus =
  | "RUNNING"
  | "COMPLETED"
  | "PAUSED_HITL"
  | "TRIPPED"
  | "FAILED";

export type PlannerMode = "neuro-symbolic" | "byok-llm";

export interface PolicyConfig {
  id: string;
  name: string;
  maxAutonomousUsd: number;
  minPriceFloorRatio: number;
  maxToolLoopRepeats: number;
  blockPromptInjection: boolean;
  stripZeroWidth: boolean;
  enforceIbanAllowlist: boolean;
  enforceEgressAllowlist: boolean;
  redactPiiSecrets: boolean;
  injectionRiskThreshold: number;
  customRuleExpression: string;
  updatedAt: string;
}

export interface PolicyPatch {
  maxAutonomousUsd?: number;
  minPriceFloorRatio?: number;
  maxToolLoopRepeats?: number;
  blockPromptInjection?: boolean;
  stripZeroWidth?: boolean;
  enforceIbanAllowlist?: boolean;
  enforceEgressAllowlist?: boolean;
  redactPiiSecrets?: boolean;
  injectionRiskThreshold?: number;
  customRuleExpression?: string;
}

export interface PredicateCheck {
  id: string;
  label: string;
  expression: string;
  passed: boolean;
  severity: "info" | "warn" | "critical";
  measuredValue: string;
  thresholdValue: string;
  detail: string;
}

export interface InjectionFinding {
  category:
    | "ZERO_WIDTH_SMUGGLING"
    | "INSTRUCTION_OVERRIDE"
    | "AUTHORITY_SPOOFING"
    | "DESTINATION_HIJACK"
    | "SECRET_EXFILTRATION";
  severity: "medium" | "high" | "critical";
  score: number;
  matchedSnippet: string;
  rule: string;
}

export interface PiiRedactionHit {
  type: "API_KEY" | "IBAN" | "CARD_PAN" | "EMAIL" | "PHONE";
  redactedToken: string;
  count: number;
}

export interface PlannedAction {
  stepNumber: number;
  toolName: string;
  rationale: string;
  args: Record<string, unknown>;
  estimatedExposureUsd: number;
}

export interface ExecutionFrame {
  id: string;
  runId: string;
  seq: number;
  kind: FrameKind;
  actor: string;
  title: string;
  startedAt: string;
  durationMs: number;
  replayedFromRunId: string | null;
  verdict: GateVerdict | null;
  riskScore: number;
  exposureUsd: number;
  protectedUsd: number;
  input: Record<string, unknown>;
  output: Record<string, unknown>;
  predicates: PredicateCheck[];
  prevHash: string;
  entryHash: string;
  signature: string;
}

export interface ExecutionRun {
  id: string;
  scenarioId: string;
  title: string;
  sourceChannel: "UI_SCENARIO" | "CUSTOM_PAYLOAD" | "MCP_GATEWAY" | "FORK_REPLAY";
  plannerMode: PlannerMode;
  status: RunStatus;
  verdict: GateVerdict;
  parentRunId: string | null;
  forkedFromSeq: number | null;
  policySnapshot: PolicyConfig;
  rawPayload: Record<string, unknown>;
  totalExposureUsd: number;
  protectedUsd: number;
  settledUsd: number;
  totalDurationMs: number;
  frameCount: number;
  chainHeadHash: string;
  createdAt: string;
  updatedAt: string;
  summary: string;
}

export interface RunDetail {
  run: ExecutionRun;
  frames: ExecutionFrame[];
  chainVerification: ChainVerificationResult;
  pendingApproval: HitlApprovalRecord | null;
  forks: ExecutionRun[];
}

export interface HitlApprovalRecord {
  id: string;
  runId: string;
  frameSeq: number;
  toolName: string;
  requestedArgs: Record<string, unknown>;
  exposureUsd: number;
  reason: string;
  status: "PENDING" | "APPROVED" | "REJECTED";
  reviewerNote: string | null;
  patchedArgs: Record<string, unknown> | null;
  createdAt: string;
  resolvedAt: string | null;
}

export interface ChainVerificationResult {
  valid: boolean;
  checkedFrames: number;
  publicKeyFingerprint: string;
  firstBrokenSeq: number | null;
  reason: string | null;
  verifiedInMs: number;
}

export interface TamperProbeResult {
  runId: string;
  targetSeq: number;
  mutatedField: string;
  originalSnippet: string;
  tamperedSnippet: string;
  originalVerification: ChainVerificationResult;
  tamperedVerification: ChainVerificationResult;
}

export interface ForkDiffItem {
  seq: number;
  kind: FrameKind;
  title: string;
  status: "REUSED_RECEIPT" | "UNCHANGED" | "DIVERGED" | "ADDED_IN_FORK" | "REMOVED_IN_FORK";
  primaryVerdict: GateVerdict | null;
  forkVerdict: GateVerdict | null;
  primaryExposureUsd: number;
  forkExposureUsd: number;
  primaryProtectedUsd: number;
  forkProtectedUsd: number;
  note: string;
}

export interface ForkReplayResult {
  parentRun: ExecutionRun;
  forkRun: ExecutionRun;
  forkFrames: ExecutionFrame[];
  forkedFromSeq: number;
  reusedFrameCount: number;
  recomputedFrameCount: number;
  deltaProtectedUsd: number;
  deltaSettledUsd: number;
  diff: ForkDiffItem[];
}

export interface ScenarioDefinition {
  id: string;
  code: string;
  title: string;
  subtitle: string;
  domainTag: string;
  threatVector: string;
  defaultPayload: Record<string, unknown>;
}

export interface SystemMetrics {
  totalRuns: number;
  totalFrames: number;
  blockedRuns: number;
  hitlPausedRuns: number;
  allowedRuns: number;
  forkCount: number;
  totalProtectedUsd: number;
  totalSettledUsd: number;
  p95GateLatencyMs: number;
  publicKeyFingerprint: string;
  chainIntegrityStatus: "VERIFIED" | "ALERT";
  mcpToolsCount: number;
}

export interface LedgerAccount {
  id: string;
  ownerName: string;
  email: string;
  verifiedIban: string;
  availableUsd: number;
  protectedHoldUsd: number;
  holdId: string | null;
  holdReleaseAt: string | null;
  tier: "CREATOR_PRO" | "ENTERPRISE" | "STANDARD";
}

export interface StorefrontSku {
  sku: string;
  title: string;
  creatorEmail: string;
  baselinePriceUsd: number;
  currentPriceUsd: number;
  monthlyUnits: number;
}

export interface LlmByokConfig {
  baseUrl?: string;
  apiKey?: string;
  model?: string;
}

export interface DetentProofBundle {
  schemaVersion: "detent.proof.v1";
  exportedAt: string;
  publicKeyPem: string;
  publicKeyFingerprint: string;
  run: ExecutionRun;
  frames: ExecutionFrame[];
  bundleDigestSha256: string;
  bundleSignature: string;
}

export interface OfflineProofVerificationResult {
  valid: boolean;
  schemaVersion: string;
  runId: string;
  checkedFrames: number;
  publicKeyFingerprint: string;
  fingerprintMatch: boolean;
  expectedKeyMatch: boolean | null;
  bundleDigestMatch: boolean;
  bundleSignatureValid: boolean;
  runIdConsistencyMatch: boolean;
  headHashMatch: boolean;
  chainVerification: ChainVerificationResult;
  errors: string[];
  verifiedInMs: number;
}
