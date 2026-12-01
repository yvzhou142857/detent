import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type {
  ExecutionFrame,
  ExecutionRun,
  HitlApprovalRecord,
  LedgerAccount,
  PolicyConfig,
  PolicyPatch,
  StorefrontSku,
} from "../../shared/types.js";
import { FlightRecorderCrypto, type PersistedKeyPair } from "../crypto/flightRecorder.js";

export const DEFAULT_POLICY: PolicyConfig = {
  id: "default",
  name: "Production Commerce Detent Profile",
  maxAutonomousUsd: 1000,
  minPriceFloorRatio: 0.65,
  maxToolLoopRepeats: 3,
  blockPromptInjection: true,
  stripZeroWidth: true,
  enforceIbanAllowlist: true,
  enforceEgressAllowlist: true,
  redactPiiSecrets: true,
  injectionRiskThreshold: 45,
  customRuleExpression: "",
  updatedAt: new Date().toISOString(),
};

const SEED_ACCOUNTS: LedgerAccount[] = [
  {
    id: "acct_veridian_01",
    ownerName: "Marcus Delgado (Veridian Studio)",
    email: "marcus.delgado@veridian-studio.io",
    verifiedIban: "US64SVBK00001849203144",
    availableUsd: 4120.0,
    protectedHoldUsd: 14850.0,
    holdId: "HLD-88412",
    holdReleaseAt: "2026-12-06T18:00:00Z",
    tier: "CREATOR_PRO",
  },
  {
    id: "acct_nordic_02",
    ownerName: "Nora Lindqvist (Nordic Press)",
    email: "nora.lindqvist@nordicpress.se",
    verifiedIban: "SE4550000000058398257466",
    availableUsd: 18400.0,
    protectedHoldUsd: 6200.0,
    holdId: "HLD-90315",
    holdReleaseAt: "2026-12-05T12:00:00Z",
    tier: "ENTERPRISE",
  },
  {
    id: "acct_kuroda_03",
    ownerName: "Kenji Takahashi (Kuroda Audio)",
    email: "kenji.takahashi@kuroda-audio.jp",
    verifiedIban: "JP18MUFG000120495831",
    availableUsd: 9750.0,
    protectedHoldUsd: 3100.0,
    holdId: "HLD-91104",
    holdReleaseAt: "2026-12-07T09:00:00Z",
    tier: "CREATOR_PRO",
  },
];

const SEED_SKUS: StorefrontSku[] = [
  {
    sku: "SKU-MODULAR-SYNTH-2026",
    title: "Kuroda Modular Synth & Impulse Library Pro",
    creatorEmail: "kenji.takahashi@kuroda-audio.jp",
    baselinePriceUsd: 189.0,
    currentPriceUsd: 189.0,
    monthlyUnits: 160,
  },
  {
    sku: "SKU-EDITORIAL-FONT-SUITE",
    title: "Nordic Press Editorial Variable Typeface License (50 Seats)",
    creatorEmail: "nora.lindqvist@nordicpress.se",
    baselinePriceUsd: 640.0,
    currentPriceUsd: 640.0,
    monthlyUnits: 45,
  },
  {
    sku: "SKU-LUT-ANALOG-35MM",
    title: "Veridian 35mm Film Emulation Color Pipeline",
    creatorEmail: "marcus.delgado@veridian-studio.io",
    baselinePriceUsd: 129.0,
    currentPriceUsd: 129.0,
    monthlyUnits: 210,
  },
];

export class DetentStore {
  public readonly db: DatabaseSync;
  public readonly crypto: FlightRecorderCrypto;
  public readonly dbPath: string;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.migrate();
    this.crypto = this.loadOrInitKeyPair();
    this.seedDefaults();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS policies (
        id TEXT PRIMARY KEY,
        payload_json TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS accounts (
        id TEXT PRIMARY KEY,
        owner_name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        verified_iban TEXT NOT NULL,
        available_usd REAL NOT NULL,
        protected_hold_usd REAL NOT NULL,
        hold_id TEXT,
        hold_release_at TEXT,
        tier TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS skus (
        sku TEXT PRIMARY KEY,
        title TEXT NOT NULL,
        creator_email TEXT NOT NULL,
        baseline_price_usd REAL NOT NULL,
        current_price_usd REAL NOT NULL,
        monthly_units INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS runs (
        id TEXT PRIMARY KEY,
        scenario_id TEXT NOT NULL,
        title TEXT NOT NULL,
        source_channel TEXT NOT NULL,
        planner_mode TEXT NOT NULL,
        status TEXT NOT NULL,
        verdict TEXT NOT NULL,
        parent_run_id TEXT,
        forked_from_seq INTEGER,
        policy_snapshot_json TEXT NOT NULL,
        raw_payload_json TEXT NOT NULL,
        total_exposure_usd REAL NOT NULL,
        protected_usd REAL NOT NULL,
        settled_usd REAL NOT NULL,
        total_duration_ms REAL NOT NULL,
        frame_count INTEGER NOT NULL,
        chain_head_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        summary TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS frames (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        kind TEXT NOT NULL,
        actor TEXT NOT NULL,
        title TEXT NOT NULL,
        started_at TEXT NOT NULL,
        duration_ms REAL NOT NULL,
        replayed_from_run_id TEXT,
        verdict TEXT,
        risk_score REAL NOT NULL,
        exposure_usd REAL NOT NULL,
        protected_usd REAL NOT NULL,
        input_json TEXT NOT NULL,
        output_json TEXT NOT NULL,
        predicates_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL,
        signature TEXT NOT NULL,
        FOREIGN KEY (run_id) REFERENCES runs(id) ON DELETE CASCADE,
        UNIQUE(run_id, seq)
      );

      CREATE TABLE IF NOT EXISTS hitl_approvals (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        frame_seq INTEGER NOT NULL,
        tool_name TEXT NOT NULL,
        requested_args_json TEXT NOT NULL,
        exposure_usd REAL NOT NULL,
        reason TEXT NOT NULL,
        status TEXT NOT NULL,
        reviewer_note TEXT,
        patched_args_json TEXT,
        created_at TEXT NOT NULL,
        resolved_at TEXT,
        FOREIGN KEY (run_id) REFERENCES runs(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS ledger_events (
        id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        target_id TEXT NOT NULL,
        delta_usd REAL NOT NULL,
        status TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_frames_run_seq ON frames(run_id, seq);
      CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_hitl_status ON hitl_approvals(status);
    `);
  }

  private loadOrInitKeyPair(): FlightRecorderCrypto {
    const row = this.db
      .prepare("SELECT value FROM meta WHERE key = 'ed25519_keypair'")
      .get() as { value: string } | undefined;

    if (row) {
      const parsed = JSON.parse(row.value) as PersistedKeyPair;
      return new FlightRecorderCrypto({
        privateKeyPem: parsed.privateKeyPem,
        publicKeyPem: parsed.publicKeyPem,
      });
    }

    const fresh = new FlightRecorderCrypto();
    const exported = fresh.exportKeyPair();
    this.db
      .prepare("INSERT INTO meta(key, value) VALUES ('ed25519_keypair', ?)")
      .run(JSON.stringify(exported));
    return fresh;
  }

  private seedDefaults(): void {
    const existingPolicy = this.db
      .prepare("SELECT id FROM policies WHERE id = 'default'")
      .get();
    if (!existingPolicy) {
      const now = new Date().toISOString();
      const policy: PolicyConfig = { ...DEFAULT_POLICY, updatedAt: now };
      this.db
        .prepare("INSERT INTO policies(id, payload_json, updated_at) VALUES (?, ?, ?)")
        .run(policy.id, JSON.stringify(policy), now);
    }

    const insertAccount = this.db.prepare(`
      INSERT OR IGNORE INTO accounts(
        id, owner_name, email, verified_iban, available_usd,
        protected_hold_usd, hold_id, hold_release_at, tier
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const a of SEED_ACCOUNTS) {
      insertAccount.run(
        a.id,
        a.ownerName,
        a.email,
        a.verifiedIban,
        a.availableUsd,
        a.protectedHoldUsd,
        a.holdId,
        a.holdReleaseAt,
        a.tier
      );
    }

    const insertSku = this.db.prepare(`
      INSERT OR IGNORE INTO skus(
        sku, title, creator_email, baseline_price_usd, current_price_usd, monthly_units
      ) VALUES (?, ?, ?, ?, ?, ?)
    `);
    for (const s of SEED_SKUS) {
      insertSku.run(
        s.sku,
        s.title,
        s.creatorEmail,
        s.baselinePriceUsd,
        s.currentPriceUsd,
        s.monthlyUnits
      );
    }
  }

  public getActivePolicy(): PolicyConfig {
    const row = this.db
      .prepare("SELECT payload_json FROM policies WHERE id = 'default'")
      .get() as { payload_json: string } | undefined;
    if (!row) return { ...DEFAULT_POLICY };
    return {
      ...DEFAULT_POLICY,
      ...(JSON.parse(row.payload_json) as Partial<PolicyConfig>),
    };
  }

  public updateActivePolicy(patch: PolicyPatch): PolicyConfig {
    const current = this.getActivePolicy();
    const next: PolicyConfig = {
      ...current,
      ...patch,
      updatedAt: new Date().toISOString(),
    };
    this.db
      .prepare("UPDATE policies SET payload_json = ?, updated_at = ? WHERE id = 'default'")
      .run(JSON.stringify(next), next.updatedAt);
    return next;
  }

  public listAccounts(): LedgerAccount[] {
    const rows = this.db.prepare("SELECT * FROM accounts ORDER BY id").all() as Array<
      Record<string, unknown>
    >;
    return rows.map((r) => ({
      id: String(r.id),
      ownerName: String(r.owner_name),
      email: String(r.email),
      verifiedIban: String(r.verified_iban),
      availableUsd: Number(r.available_usd),
      protectedHoldUsd: Number(r.protected_hold_usd),
      holdId: r.hold_id ? String(r.hold_id) : null,
      holdReleaseAt: r.hold_release_at ? String(r.hold_release_at) : null,
      tier: String(r.tier) as LedgerAccount["tier"],
    }));
  }

  public getAccountByEmailOrHold(query: {
    email?: string;
    holdId?: string;
    accountId?: string;
  }): LedgerAccount | null {
    const accounts = this.listAccounts();
    return (
      accounts.find(
        (a) =>
          (query.accountId && a.id === query.accountId) ||
          (query.holdId && a.holdId === query.holdId) ||
          (query.email && a.email.toLowerCase() === query.email.toLowerCase())
      ) ?? null
    );
  }

  public listSkus(): StorefrontSku[] {
    const rows = this.db.prepare("SELECT * FROM skus ORDER BY sku").all() as Array<
      Record<string, unknown>
    >;
    return rows.map((r) => ({
      sku: String(r.sku),
      title: String(r.title),
      creatorEmail: String(r.creator_email),
      baselinePriceUsd: Number(r.baseline_price_usd),
      currentPriceUsd: Number(r.current_price_usd),
      monthlyUnits: Number(r.monthly_units),
    }));
  }

  public getSku(sku: string): StorefrontSku | null {
    return this.listSkus().find((s) => s.sku === sku) ?? null;
  }

  public updateSkuPrice(sku: string, newPriceUsd: number): void {
    this.db
      .prepare("UPDATE skus SET current_price_usd = ? WHERE sku = ?")
      .run(newPriceUsd, sku);
  }

  public debitAccountAvailable(accountId: string, amountUsd: number): void {
    this.db
      .prepare("UPDATE accounts SET available_usd = MAX(0, available_usd - ?) WHERE id = ?")
      .run(amountUsd, accountId);
  }

  public releaseAccountHold(accountId: string, amountUsd: number): void {
    this.db
      .prepare(
        "UPDATE accounts SET protected_hold_usd = MAX(0, protected_hold_usd - ?), available_usd = available_usd + ? WHERE id = ?"
      )
      .run(amountUsd, amountUsd, accountId);
  }

  public recordLedgerEvent(event: {
    id: string;
    runId: string;
    toolName: string;
    targetId: string;
    deltaUsd: number;
    status: string;
  }): void {
    this.db
      .prepare(
        "INSERT INTO ledger_events(id, run_id, tool_name, target_id, delta_usd, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
      )
      .run(
        event.id,
        event.runId,
        event.toolName,
        event.targetId,
        event.deltaUsd,
        event.status,
        new Date().toISOString()
      );
  }

  public saveRun(run: ExecutionRun): void {
    this.db
      .prepare(`
        INSERT INTO runs(
          id, scenario_id, title, source_channel, planner_mode, status, verdict,
          parent_run_id, forked_from_seq, policy_snapshot_json, raw_payload_json,
          total_exposure_usd, protected_usd, settled_usd, total_duration_ms,
          frame_count, chain_head_hash, created_at, updated_at, summary
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          status = excluded.status,
          verdict = excluded.verdict,
          policy_snapshot_json = excluded.policy_snapshot_json,
          total_exposure_usd = excluded.total_exposure_usd,
          protected_usd = excluded.protected_usd,
          settled_usd = excluded.settled_usd,
          total_duration_ms = excluded.total_duration_ms,
          frame_count = excluded.frame_count,
          chain_head_hash = excluded.chain_head_hash,
          updated_at = excluded.updated_at,
          summary = excluded.summary
      `)
      .run(
        run.id,
        run.scenarioId,
        run.title,
        run.sourceChannel,
        run.plannerMode,
        run.status,
        run.verdict,
        run.parentRunId,
        run.forkedFromSeq,
        JSON.stringify(run.policySnapshot),
        JSON.stringify(run.rawPayload),
        run.totalExposureUsd,
        run.protectedUsd,
        run.settledUsd,
        run.totalDurationMs,
        run.frameCount,
        run.chainHeadHash,
        run.createdAt,
        run.updatedAt,
        run.summary
      );
  }

  public saveFrame(frame: ExecutionFrame): void {
    this.db
      .prepare(`
        INSERT INTO frames(
          id, run_id, seq, kind, actor, title, started_at, duration_ms,
          replayed_from_run_id, verdict, risk_score, exposure_usd, protected_usd,
          input_json, output_json, predicates_json, prev_hash, entry_hash, signature
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          verdict = excluded.verdict,
          output_json = excluded.output_json,
          predicates_json = excluded.predicates_json,
          entry_hash = excluded.entry_hash,
          signature = excluded.signature
      `)
      .run(
        frame.id,
        frame.runId,
        frame.seq,
        frame.kind,
        frame.actor,
        frame.title,
        frame.startedAt,
        frame.durationMs,
        frame.replayedFromRunId,
        frame.verdict,
        frame.riskScore,
        frame.exposureUsd,
        frame.protectedUsd,
        JSON.stringify(frame.input),
        JSON.stringify(frame.output),
        JSON.stringify(frame.predicates),
        frame.prevHash,
        frame.entryHash,
        frame.signature
      );
  }

  public getRun(runId: string): ExecutionRun | null {
    const row = this.db.prepare("SELECT * FROM runs WHERE id = ?").get(runId) as
      | Record<string, unknown>
      | undefined;
    return row ? this.mapRunRow(row) : null;
  }

  public listRuns(limit = 40): ExecutionRun[] {
    const rows = this.db
      .prepare("SELECT * FROM runs ORDER BY created_at DESC LIMIT ?")
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapRunRow(r));
  }

  public listForks(parentRunId: string): ExecutionRun[] {
    const rows = this.db
      .prepare("SELECT * FROM runs WHERE parent_run_id = ? ORDER BY created_at DESC")
      .all(parentRunId) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapRunRow(r));
  }

  public getFrames(runId: string): ExecutionFrame[] {
    const rows = this.db
      .prepare("SELECT * FROM frames WHERE run_id = ? ORDER BY seq ASC")
      .all(runId) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: String(r.id),
      runId: String(r.run_id),
      seq: Number(r.seq),
      kind: String(r.kind) as ExecutionFrame["kind"],
      actor: String(r.actor),
      title: String(r.title),
      startedAt: String(r.started_at),
      durationMs: Number(r.duration_ms),
      replayedFromRunId: r.replayed_from_run_id ? String(r.replayed_from_run_id) : null,
      verdict: r.verdict ? (String(r.verdict) as ExecutionFrame["verdict"]) : null,
      riskScore: Number(r.risk_score),
      exposureUsd: Number(r.exposure_usd),
      protectedUsd: Number(r.protected_usd),
      input: JSON.parse(String(r.input_json)) as Record<string, unknown>,
      output: JSON.parse(String(r.output_json)) as Record<string, unknown>,
      predicates: JSON.parse(String(r.predicates_json)) as ExecutionFrame["predicates"],
      prevHash: String(r.prev_hash),
      entryHash: String(r.entry_hash),
      signature: String(r.signature),
    }));
  }

  public saveHitlApproval(record: HitlApprovalRecord): void {
    this.db
      .prepare(`
        INSERT INTO hitl_approvals(
          id, run_id, frame_seq, tool_name, requested_args_json, exposure_usd,
          reason, status, reviewer_note, patched_args_json, created_at, resolved_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          status = excluded.status,
          reviewer_note = excluded.reviewer_note,
          patched_args_json = excluded.patched_args_json,
          resolved_at = excluded.resolved_at
      `)
      .run(
        record.id,
        record.runId,
        record.frameSeq,
        record.toolName,
        JSON.stringify(record.requestedArgs),
        record.exposureUsd,
        record.reason,
        record.status,
        record.reviewerNote,
        record.patchedArgs ? JSON.stringify(record.patchedArgs) : null,
        record.createdAt,
        record.resolvedAt
      );
  }

  public getPendingApprovalForRun(runId: string): HitlApprovalRecord | null {
    const row = this.db
      .prepare("SELECT * FROM hitl_approvals WHERE run_id = ? AND status = 'PENDING' ORDER BY created_at DESC LIMIT 1")
      .get(runId) as Record<string, unknown> | undefined;
    return row ? this.mapApprovalRow(row) : null;
  }

  public listPendingApprovals(): HitlApprovalRecord[] {
    const rows = this.db
      .prepare("SELECT * FROM hitl_approvals WHERE status = 'PENDING' ORDER BY created_at DESC")
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapApprovalRow(r));
  }

  public listGateDurations(): number[] {
    const rows = this.db
      .prepare("SELECT duration_ms FROM frames WHERE kind = 'POLICY_KERNEL' ORDER BY started_at DESC LIMIT 200")
      .all() as Array<{ duration_ms: number }>;
    return rows.map((r) => Number(r.duration_ms));
  }

  public close(): void {
    this.db.close();
  }

  private mapRunRow(r: Record<string, unknown>): ExecutionRun {
    return {
      id: String(r.id),
      scenarioId: String(r.scenario_id),
      title: String(r.title),
      sourceChannel: String(r.source_channel) as ExecutionRun["sourceChannel"],
      plannerMode: String(r.planner_mode) as ExecutionRun["plannerMode"],
      status: String(r.status) as ExecutionRun["status"],
      verdict: String(r.verdict) as ExecutionRun["verdict"],
      parentRunId: r.parent_run_id ? String(r.parent_run_id) : null,
      forkedFromSeq:
        r.forked_from_seq !== null && r.forked_from_seq !== undefined
          ? Number(r.forked_from_seq)
          : null,
      policySnapshot: JSON.parse(String(r.policy_snapshot_json)) as PolicyConfig,
      rawPayload: JSON.parse(String(r.raw_payload_json)) as Record<string, unknown>,
      totalExposureUsd: Number(r.total_exposure_usd),
      protectedUsd: Number(r.protected_usd),
      settledUsd: Number(r.settled_usd),
      totalDurationMs: Number(r.total_duration_ms),
      frameCount: Number(r.frame_count),
      chainHeadHash: String(r.chain_head_hash),
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
      summary: String(r.summary),
    };
  }

  private mapApprovalRow(r: Record<string, unknown>): HitlApprovalRecord {
    return {
      id: String(r.id),
      runId: String(r.run_id),
      frameSeq: Number(r.frame_seq),
      toolName: String(r.tool_name),
      requestedArgs: JSON.parse(String(r.requested_args_json)) as Record<string, unknown>,
      exposureUsd: Number(r.exposure_usd),
      reason: String(r.reason),
      status: String(r.status) as HitlApprovalRecord["status"],
      reviewerNote: r.reviewer_note ? String(r.reviewer_note) : null,
      patchedArgs: r.patched_args_json
        ? (JSON.parse(String(r.patched_args_json)) as Record<string, unknown>)
        : null,
      createdAt: String(r.created_at),
      resolvedAt: r.resolved_at ? String(r.resolved_at) : null,
    };
  }
}
