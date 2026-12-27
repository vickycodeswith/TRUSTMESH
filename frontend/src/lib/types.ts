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
