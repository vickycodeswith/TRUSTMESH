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
  deploymentMode?: string;
  demoMode: boolean;
  judgeAccessEnabled?: boolean;
  ephemeralStorage?: boolean;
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

export interface Organization {
  id: string;
  name: string;
  role: "admin" | "member" | "demo";
  createdAt: string;
}

export interface APIKeyRecord {
  id: string;
  orgId: string;
  label: string;
  role: "admin" | "member" | "demo";
  createdAt: string;
  revokedAt?: string;
}

export interface CapabilityRecord {
  id: string;
  name: string;
  description: string;
  tags: string[];
}

export interface EndpointRecord {
  id: string;
  url: string;
  protocolBinding: string;
  protocolVersion: string;
  isPrimary: boolean;
  verified: boolean;
}

export interface AgentRecord {
  id: string;
  orgId: string;
  name: string;
  description: string;
  ownerName: string;
  category: string;
  tenant: string;
  visibility: "public" | "private";
  status: string;
  availability: string;
  jwsVerified: boolean;
  cardSha256: string;
  protocolVersion: string;
  ttlSeconds: number;
  activeKeyId: string;
  publicKey: string;
  lastSeenAt: string;
  expiresAt: string;
  createdAt: string;
  updatedAt: string;
  capabilities: CapabilityRecord[];
  endpoints: EndpointRecord[];
}

export interface AgentCardRecord {
  agentId: string;
  cardJson: string;
  cardSha256: string;
  jwsProtected: string;
  jwsSignature: string;
  jwsHeader: string;
  jwsKeyId: string;
  jwsVerified: boolean;
  updatedAt: string;
}

export interface DiscoverResponse {
  agents: AgentRecord[];
  trust?: Record<string, ReputationSnapshotRecord>;
}

export interface ExecutionReceiptRecord {
  id: string;
  taskId: string;
  requesterAgentId: string;
  requesterOrgId: string;
  executorAgentId: string;
  executorOrgId: string;
  verifierAgentId?: string;
  reviewerAgentId?: string;
  callerAssignmentId: string;
  executorAssignmentId: string;
  inputSha256: string;
  outputSha256: string;
  completionStatus: string;
  completedAt: string;
  evidenceSha256: string;
  verdict: string;
  receiptHash: string;
  hubKeyId: string;
  hubSig: string;
  agentSig?: string;
  createdAt: string;
}

export interface EvidenceRecord {
  id: string;
  taskId: string;
  receiptId: string;
  subjectAgentId: string;
  verifierType: string;
  verifierAgentId?: string;
  verdict: string;
  score: number;
  checksJson: string;
  evidenceSha256: string;
  verifierSig?: string;
  createdAt: string;
}

export interface ReceiptBundle {
  receipt: ExecutionReceiptRecord;
  evidence: EvidenceRecord[];
}

export interface ReviewRecord {
  id: string;
  taskId: string;
  receiptId: string;
  receiptHash: string;
  reviewerAgentId: string;
  reviewerOrgId: string;
  subjectAgentId: string;
  subjectOrgId: string;
  rating: number;
  outcomeTag: string;
  comment: string;
  baseWeight: number;
  effectiveWeight: number;
  sybilRiskScore: number;
  sybilFlagsJson: string;
  reviewerKeyId: string;
  reviewerSig: string;
  createdAt: string;
}

export interface ReputationEventRecord {
  id: number;
  agentId: string;
  taskId?: string;
  receiptId?: string;
  sourceType: string;
  delta: number;
  scoreAfter: number;
  trustStateAfter: string;
  reason: string;
  detailsJson: string;
  createdAt: string;
}

export interface TrustModelInfo {
  version: string;
  neutralPrior: number;
  weightIdentity: number;
  weightReliability: number;
  weightVerification: number;
  weightReview: number;
  reliabilityAlpha: number;
  verificationAlpha: number;
  reviewPriorWeight: number;
  tamperPenaltyUnit: number;
  disclaimer: string;
}

export interface HubIdentity {
  keyId: string;
  publicKey: string;
  algorithm?: string;
}

export interface TrustOverviewResponse {
  model: TrustModelInfo;
  hubKey: HubIdentity;
  stateCounts: Record<string, number>;
  snapshots: ReputationSnapshotRecord[];
  quarantined: ReputationSnapshotRecord[];
}

export interface TrustExplanation {
  modelVersion: string;
  formula: string;
  distinctReviewOrgs: number;
  consecutiveClean: number;
  reasons: string[];
  disclaimer: string;
}

export interface AgentTrustDetail {
  snapshot: ReputationSnapshotRecord;
  recomputedMatch: boolean;
  recentEvents: ReputationEventRecord[];
  explanation: TrustExplanation;
}

export interface TaskRecord {
  id: string;
  contextId: string;
  tenant?: string;
  callerAgentId: string;
  callerOrgId: string;
  targetAgentId: string;
  targetOrgId: string;
  state: string;
  statusMessageJson?: string;
  statusTimestamp: string;
  artifactsJson: string;
  historyJson: string;
  metadataJson: string;
  createdAt: string;
  updatedAt: string;
}

export interface TaskAssignmentRecord {
  id: string;
  taskId: string;
  agentId: string;
  role: string;
  status: string;
  assignedAt: string;
  updatedAt: string;
}

export interface TaskEventRecord {
  id: number;
  taskId: string;
  seq: number;
  eventType: string;
  payloadJson: string;
  createdAt: string;
}

export interface CorpusDocument {
  id: string;
  title: string;
  tags: string[];
  summary?: string;
}

export interface CorpusSummary {
  id: string;
  title: string;
  description?: string;
  documents?: CorpusDocument[];
}
