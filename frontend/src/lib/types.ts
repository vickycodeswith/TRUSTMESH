export interface DBHealthStatus {
  ok: boolean;
  driver: string;
  journalMode: string;
  foreignKeys: boolean;
  schemaVersion: number;
}

export interface HealthResponse {
  status: string;
  service: string;
  protocolVersion: string;
  milestone: string;
  demoMode: boolean;
  timestamp: string;
  db: DBHealthStatus;
  nonceDbOk: boolean;
}

export interface WorkflowRecord {
  id: string;
  orgId: string;
  requesterAgentId: string;
  title: string;
  prompt: string;
  corpusId: string;
  minTrust: number;
  state: "PENDING" | "RUNNING" | "PAUSED" | "COMPLETED" | "FAILED" | "CANCELED";
  currentStep: string;
  maxRetries: number;
  finalResultJson?: string;
  errorMessage?: string;
  createdAt: string;
  updatedAt: string;
  completedAt?: string;
}

export interface WorkflowSubtaskRecord {
  id: string;
  workflowId: string;
  stepOrder: number;
  stepKey: string;
  requiredCapability: string;
  dependsOnSubtaskId?: string;
  state: string;
  assignedAgentId?: string;
  selectionReason: string;
  a2aTaskId?: string;
  receiptId?: string;
  verdict: string;
  attemptCount: number;
  maxAttempts: number;
  outputJson?: string;
  errorMessage?: string;
  updatedAt: string;
}

export interface WorkflowEventRecord {
  id: number;
  workflowId: string;
  subtaskId?: string;
  eventType: string;
  summary: string;
  detailsJson: string;
  createdAt: string;
}

export interface WorkflowDetail {
  workflow: WorkflowRecord;
  subtasks: WorkflowSubtaskRecord[];
  events: WorkflowEventRecord[];
}

export interface ReputationSnapshotRecord {
  agentId: string;
  trustScore: number;
  identityScore: number;
  reliabilityScore: number;
  verificationScore: number;
  reviewScore: number;
  tamperPenalty: number;
  confidence: number;
  evidenceCount: number;
  verifiedCount: number;
  partialCount: number;
  failedCount: number;
  tamperedCount: number;
  reviewCount: number;
  sybilRiskScore: number;
  trustState: string;
  explanationJson: string;
  updatedAt: string;
}

export interface SecurityEvent {
  id: number;
  severity: string;
  category: string;
  orgId?: string;
  agentId?: string;
  keyId?: string;
  outcome: string;
  reasonCode: string;
  summary: string;
  detailsJson: string;
  createdAt: string;
}

export interface AuditEvent {
  id: number;
  actorType: string;
  actorId: string;
  orgId?: string;
  action: string;
  targetType: string;
  targetId: string;
  outcome: string;
  detailsJson: string;
  createdAt: string;
}

export type AttackKind = "impersonation" | "fake-reviews" | "bad-work";

export interface AttackStep {
  stepKey: string;
  label: string;
  mechanism: string;
  outcome:
    | "BLOCKED"
    | "DAMPENED"
    | "FLAGGED"
    | "QUARANTINED"
    | "REROUTED"
    | "PASSED"
    | "VERIFIED"
    | "FAILED";
  detail: string;
  reasonCode?: string;
  httpStatus?: number;
  timestamp: string;
}

export interface RelatedIDs {
  orgIds: string[];
  agentIds: string[];
  taskIds: string[];
  receiptIds: string[];
  reviewIds: string[];
  workflowId?: string;
}

export interface InitialState {
  label: string;
  agentCount: number;
  securityEventCount: number;
  auditEventCount: number;
  targetTrustScore: number;
  targetTrustState: string;
}

export interface AttackCounts {
  accepted: number;
  rejected: number;
  dampened: number;
}

export interface AttackRun {
  id: string;
  kind: AttackKind;
  title: string;
  scenario: string;
  status: "RUNNING" | "COMPLETED" | "FAILED";
  startedAt: string;
  completedAt?: string;
  durationMs: number;
  initialState: InitialState;
  steps: AttackStep[];
  counts: AttackCounts;
  beforeTrust?: ReputationSnapshotRecord;
  afterTrust?: ReputationSnapshotRecord;
  legitAfter?: ReputationSnapshotRecord;
  relatedIds: RelatedIDs;
  securityEvents: SecurityEvent[];
  auditEvents: AuditEvent[];
  summary: string;
  honestyNote?: string;
  errorMessage?: string;
}

export interface SimulatorStatus {
  enabled: boolean;
  busy: boolean;
  runCount: number;
  ownedAgentCount: number;
  latestRuns: AttackRun[];
}

export interface ResetResult {
  resetAt: string;
  revokedAgents: string[];
  closedServers: number;
  preservedImmutableRecords: boolean;
  message: string;
}
