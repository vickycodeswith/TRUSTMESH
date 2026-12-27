package demo

import "trustmesh/internal/store"

const (
	KindImpersonation = "impersonation"
	KindFakeReviews   = "fake-reviews"
	KindBadWork       = "bad-work"
)

type AttackStep struct {
	StepKey    string `json:"stepKey"`
	Label      string `json:"label"`
	Mechanism  string `json:"mechanism"`
	Outcome    string `json:"outcome"` // BLOCKED | DAMPENED | FLAGGED | QUARANTINED | REROUTED | PASSED | VERIFIED | FAILED
	Detail     string `json:"detail"`
	ReasonCode string `json:"reasonCode,omitempty"`
	HTTPStatus int    `json:"httpStatus,omitempty"`
	Timestamp  string `json:"timestamp"`
}

type RelatedIDs struct {
	OrgIDs     []string `json:"orgIds"`
	AgentIDs   []string `json:"agentIds"`
	TaskIDs    []string `json:"taskIds"`
	ReceiptIDs []string `json:"receiptIds"`
	ReviewIDs  []string `json:"reviewIds"`
	WorkflowID string   `json:"workflowId,omitempty"`
}

type InitialState struct {
	Label         string  `json:"label"`
	AgentCount    int     `json:"agentCount"`
	SecurityCount int     `json:"securityEventCount"`
	AuditCount    int     `json:"auditEventCount"`
	TargetScore   float64 `json:"targetTrustScore"`
	TargetState   string  `json:"targetTrustState"`
}

type AttackCounts struct {
	Accepted int `json:"accepted"`
	Rejected int `json:"rejected"`
	Dampened int `json:"dampened"`
}

type AttackRun struct {
	ID             string                          `json:"id"`
	Kind           string                          `json:"kind"`
	Title          string                          `json:"title"`
	Scenario       string                          `json:"scenario"`
	Status         string                          `json:"status"` // RUNNING | COMPLETED | FAILED
	StartedAt      string                          `json:"startedAt"`
	CompletedAt    string                          `json:"completedAt,omitempty"`
	DurationMs     int64                           `json:"durationMs"`
	InitialState   InitialState                    `json:"initialState"`
	Steps          []AttackStep                    `json:"steps"`
	Counts         AttackCounts                    `json:"counts"`
	BeforeTrust    *store.ReputationSnapshotRecord `json:"beforeTrust,omitempty"`
	AfterTrust     *store.ReputationSnapshotRecord `json:"afterTrust,omitempty"`
	LegitAfter     *store.ReputationSnapshotRecord `json:"legitAfter,omitempty"`
	RelatedIDs     RelatedIDs                      `json:"relatedIds"`
	SecurityEvents []store.SecurityEvent           `json:"securityEvents"`
	AuditEvents    []store.AuditEvent              `json:"auditEvents"`
	Summary        string                          `json:"summary"`
	HonestyNote    string                          `json:"honestyNote,omitempty"`
	ErrorMessage   string                          `json:"errorMessage,omitempty"`
}

type ResetResult struct {
	ResetAt                   string   `json:"resetAt"`
	RevokedAgents             []string `json:"revokedAgents"`
	ClosedServers             int      `json:"closedServers"`
	PreservedImmutableRecords bool     `json:"preservedImmutableRecords"`
	Message                   string   `json:"message"`
}

type SimulatorStatus struct {
	Enabled         bool        `json:"enabled"`
	Busy            bool        `json:"busy"`
	RunCount        int         `json:"runCount"`
	OwnedAgentCount int         `json:"ownedAgentCount"`
	LatestRuns      []AttackRun `json:"latestRuns"`
}

type ServiceError struct {
	Code    string
	Message string
	Status  int
}

func (e *ServiceError) Error() string { return e.Message }
