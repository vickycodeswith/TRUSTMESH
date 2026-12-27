package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"trustmesh/internal/a2a"
	"trustmesh/internal/crypto"
	"trustmesh/internal/registry"
	"trustmesh/internal/reputation"
	"trustmesh/internal/security"
	"trustmesh/internal/store"
	"trustmesh/internal/trust"
)

const (
	maxSubscribersPerTask = 16
)

// Service routes canonical A2A v1.0.1 calls through M1 identity, authorization,
// replay protection, SSRF-safe networking, persistence, audit logging, and live SSE fan-out.
type Service struct {
	db     *store.DB
	reg    *registry.Service
	trust  *trust.Service
	client *a2a.Client
	mu     sync.RWMutex
	subs   map[string]map[chan a2a.StreamResponse]struct{}
}

func NewService(db *store.DB, reg *registry.Service, validator *security.EndpointValidator) *Service {
	return &Service{
		db:     db,
		reg:    reg,
		client: a2a.NewClient(validator, 30*time.Second),
		subs:   make(map[string]map[chan a2a.StreamResponse]struct{}),
	}
}

// SetTrustService wires M3 receipt issuance, deterministic verification, and reputation updates.
func (s *Service) SetTrustService(ts *trust.Service) {
	s.trust = ts
}

// SetHubSigner configures verifiable Hub Ed25519 signing on every outbound A2A request.
func (s *Service) SetHubSigner(kp crypto.KeyPair) {
	s.client.WithHubSigner(kp)
}

// ResolveVisibleAgentCard returns the canonical A2A v1.0.1 AgentCard stored for a visible agent.
func (s *Service) ResolveVisibleAgentCard(ctx context.Context, caller store.AuthIdentity, agentID string) ([]byte, *a2a.ProtocolError) {
	cardResp, err := s.reg.GetAgentCard(ctx, caller, agentID)
	if err != nil {
		return nil, mapRegistryErrToA2A(err)
	}
	return cardResp.Card, nil
}

// SendMessage verifies caller identity/signature/nonce, checks target visibility/status,
// forwards via SSRF-safe A2A v1.0.1 client, persists task + assignments + events, and records audit.
func (s *Service) SendMessage(
	ctx context.Context,
	caller store.AuthIdentity,
	targetAgentID string,
	hdr registry.AgentRequestHeaders,
	method, pathAndQuery string,
	rawBody []byte,
) (a2a.SendMessageResponse, *a2a.ProtocolError) {
	if caller.Role == store.RoleDemo {
		return a2a.SendMessageResponse{}, &a2a.ProtocolError{Code: a2a.CodeInvalidRequest, Reason: "DEMO_READ_ONLY", Message: "demo role is read-only", HTTPStatus: http.StatusForbidden, GRPCStatus: "PERMISSION_DENIED"}
	}
	req, pErr := a2a.DecodeSendMessageRequest(rawBody)
	if pErr != nil {
		return a2a.SendMessageResponse{}, pErr
	}
	target, callerKey, epURL, pErr := s.authorizeAndVerifyRoute(ctx, caller, targetAgentID, hdr, method, pathAndQuery, rawBody)
	if pErr != nil {
		return a2a.SendMessageResponse{}, pErr
	}

	resp, _, statusCode, err := s.client.SendMessage(ctx, epURL, target.ID, req)
	if err != nil {
		s.recordAudit(ctx, "agent", callerKey.AgentID, caller.OrgID, "a2a.send_message", "agent", target.ID, "failed",
			map[string]any{"httpStatus": statusCode, "error": err.Error()})
		return a2a.SendMessageResponse{}, a2a.ErrInvalidAgentResponse(fmt.Sprintf("upstream agent call failed (HTTP %d): %v", statusCode, err))
	}

	if resp.Task != nil {
		if err := s.persistTaskSnapshot(ctx, caller, callerKey.AgentID, target, resp.Task, "task", a2a.StreamResponse{Task: resp.Task}); err != nil {
			return a2a.SendMessageResponse{}, a2a.ErrInternal("failed to persist task")
		}
		if s.trust != nil && resp.Task.Status.State.IsTerminal() {
			_, _ = s.trust.IssueReceiptAndVerify(ctx, resp.Task.ID)
		}
		s.publish(resp.Task.ID, a2a.StreamResponse{Task: resp.Task})
		s.recordAudit(ctx, "agent", callerKey.AgentID, caller.OrgID, "a2a.send_message", "task", resp.Task.ID, "allowed",
			map[string]any{"targetAgentId": target.ID, "state": string(resp.Task.Status.State)})
	} else {
		s.recordAudit(ctx, "agent", callerKey.AgentID, caller.OrgID, "a2a.send_message", "agent", target.ID, "allowed",
			map[string]any{"targetAgentId": target.ID, "responseType": "message"})
	}
	return resp, nil
}

// SendStreamingMessage verifies caller identity/signature/nonce, streams canonical A2A SSE events
// from the target agent, persists each event in SQLite, and relays to the caller & live subscribers.
func (s *Service) SendStreamingMessage(
	ctx context.Context,
	caller store.AuthIdentity,
	targetAgentID string,
	hdr registry.AgentRequestHeaders,
	method, pathAndQuery string,
	rawBody []byte,
	emit func(a2a.StreamResponse) error,
) *a2a.ProtocolError {
	if caller.Role == store.RoleDemo {
		return &a2a.ProtocolError{Code: a2a.CodeInvalidRequest, Reason: "DEMO_READ_ONLY", Message: "demo role is read-only", HTTPStatus: http.StatusForbidden, GRPCStatus: "PERMISSION_DENIED"}
	}
	req, pErr := a2a.DecodeSendMessageRequest(rawBody)
	if pErr != nil {
		return pErr
	}
	target, callerKey, epURL, pErr := s.authorizeAndVerifyRoute(ctx, caller, targetAgentID, hdr, method, pathAndQuery, rawBody)
	if pErr != nil {
		return pErr
	}

	var trackedTaskID string
	var trackedCtxID string
	var latestArtifacts []a2a.Artifact

	statusCode, err := s.client.SendStreamingMessage(ctx, epURL, target.ID, req, func(ev a2a.StreamResponse) error {
		if ev.Task != nil {
			trackedTaskID = ev.Task.ID
			trackedCtxID = ev.Task.ContextID
			latestArtifacts = ev.Task.Artifacts
			_ = s.persistTaskSnapshot(ctx, caller, callerKey.AgentID, target, ev.Task, "task", ev)
			s.publish(ev.Task.ID, ev)
		} else if ev.StatusUpdate != nil {
			tid := ev.StatusUpdate.TaskID
			if tid == "" {
				tid = trackedTaskID
			}
			cid := ev.StatusUpdate.ContextID
			if cid == "" {
				cid = trackedCtxID
			}
			if tid != "" {
				trackedTaskID = tid
				trackedCtxID = cid
				t := &a2a.Task{
					ID:        tid,
					ContextID: cid,
					Status:    ev.StatusUpdate.Status,
					Artifacts: latestArtifacts,
					Metadata:  ev.StatusUpdate.Metadata,
				}
				_ = s.persistTaskSnapshot(ctx, caller, callerKey.AgentID, target, t, "status_update", ev)
				if s.trust != nil && ev.StatusUpdate.Status.State.IsTerminal() {
					_, _ = s.trust.IssueReceiptAndVerify(ctx, tid)
				}
				s.publish(tid, ev)
			}
		} else if ev.ArtifactUpdate != nil {
			tid := ev.ArtifactUpdate.TaskID
			if tid == "" {
				tid = trackedTaskID
			}
			if tid != "" {
				trackedTaskID = tid
				latestArtifacts = appendOrUpdateArtifact(latestArtifacts, ev.ArtifactUpdate.Artifact, ev.ArtifactUpdate.Append)
				payloadRaw, _ := json.Marshal(ev)
				_, _ = s.db.AppendTaskEvent(ctx, tid, "artifact_update", string(payloadRaw))
				s.publish(tid, ev)
			}
		}
		return emit(ev)
	})
	if err != nil {
		s.recordAudit(ctx, "agent", callerKey.AgentID, caller.OrgID, "a2a.send_streaming_message", "agent", target.ID, "failed",
			map[string]any{"httpStatus": statusCode, "error": err.Error()})
		return a2a.ErrInvalidAgentResponse(fmt.Sprintf("streaming upstream call failed: %v", err))
	}
	s.recordAudit(ctx, "agent", callerKey.AgentID, caller.OrgID, "a2a.send_streaming_message", "task", trackedTaskID, "allowed",
		map[string]any{"targetAgentId": target.ID})
	return nil
}

// GetTask returns a canonical A2A v1.0.1 Task scoped strictly to caller/target org (or admin).
func (s *Service) GetTask(ctx context.Context, caller store.AuthIdentity, targetAgentID, taskID string) (a2a.Task, *a2a.ProtocolError) {
	if _, err := s.reg.GetAgent(ctx, caller, targetAgentID); err != nil {
		return a2a.Task{}, mapRegistryErrToA2A(err)
	}
	rec, err := s.db.GetTaskVisible(ctx, taskID, caller.OrgID, caller.Role == store.RoleAdmin)
	if err != nil || rec.TargetAgentID != targetAgentID {
		return a2a.Task{}, a2a.ErrTaskNotFound("task not found")
	}
	return recordToA2ATask(rec), nil
}

// GetTaskAny returns a task scoped strictly to caller/target org (or admin) for /tm/v1/tasks/{id}.
func (s *Service) GetTaskAny(ctx context.Context, caller store.AuthIdentity, taskID string) (store.TaskRecord, []store.TaskAssignmentRecord, error) {
	rec, err := s.db.GetTaskVisible(ctx, taskID, caller.OrgID, caller.Role == store.RoleAdmin)
	if err != nil {
		return store.TaskRecord{}, nil, err
	}
	assignments, err := s.db.ListTaskAssignments(ctx, taskID)
	return rec, assignments, err
}

// ListTasks returns canonical A2A v1.0.1 ListTasksResponse scoped strictly to caller org.
func (s *Service) ListTasks(ctx context.Context, caller store.AuthIdentity, targetAgentID, contextID, status string, pageSize int) (a2a.ListTasksResponse, *a2a.ProtocolError) {
	if targetAgentID != "" {
		if _, err := s.reg.GetAgent(ctx, caller, targetAgentID); err != nil {
			return a2a.ListTasksResponse{}, mapRegistryErrToA2A(err)
		}
	}
	if status != "" && !a2a.TaskState(status).IsValid() {
		return a2a.ListTasksResponse{}, a2a.ErrInvalidParams("invalid task status filter")
	}
	if pageSize <= 0 || pageSize > 100 {
		pageSize = 50
	}
	recs, total, err := s.db.ListTasksVisible(ctx, store.ListTasksFilter{
		CallerOrgID:   caller.OrgID,
		IsAdmin:       caller.Role == store.RoleAdmin,
		TargetAgentID: targetAgentID,
		ContextID:     contextID,
		State:         status,
		Limit:         pageSize,
	})
	if err != nil {
		return a2a.ListTasksResponse{}, a2a.ErrInternal("failed to list tasks")
	}
	tasks := make([]a2a.Task, 0, len(recs))
	for _, r := range recs {
		tasks = append(tasks, recordToA2ATask(r))
	}
	return a2a.ListTasksResponse{
		Tasks:         tasks,
		NextPageToken: "",
		PageSize:      pageSize,
		TotalSize:     total,
	}, nil
}

// ListTaskRecords returns DB task records scoped to caller org for /tm/v1/tasks.
func (s *Service) ListTaskRecords(ctx context.Context, caller store.AuthIdentity, contextID, status string, limit int) ([]store.TaskRecord, int, error) {
	return s.db.ListTasksVisible(ctx, store.ListTasksFilter{
		CallerOrgID: caller.OrgID,
		IsAdmin:     caller.Role == store.RoleAdmin,
		ContextID:   contextID,
		State:       status,
		Limit:       limit,
	})
}

// ListTaskEvents returns persisted ordered events scoped to caller org.
func (s *Service) ListTaskEvents(ctx context.Context, caller store.AuthIdentity, taskID string) ([]store.TaskEventRecord, error) {
	if _, err := s.db.GetTaskVisible(ctx, taskID, caller.OrgID, caller.Role == store.RoleAdmin); err != nil {
		return nil, err
	}
	return s.db.ListTaskEvents(ctx, taskID)
}

// CancelTask verifies caller identity/signature/nonce and ownership, forwards cancellation to
// the target agent, persists TASK_STATE_CANCELED, notifies SSE subscribers, and audits.
func (s *Service) CancelTask(
	ctx context.Context,
	caller store.AuthIdentity,
	targetAgentID, taskID string,
	hdr registry.AgentRequestHeaders,
	method, pathAndQuery string,
	rawBody []byte,
) (a2a.Task, *a2a.ProtocolError) {
	if caller.Role == store.RoleDemo {
		return a2a.Task{}, &a2a.ProtocolError{Code: a2a.CodeInvalidRequest, Reason: "DEMO_READ_ONLY", Message: "demo role is read-only", HTTPStatus: http.StatusForbidden, GRPCStatus: "PERMISSION_DENIED"}
	}
	target, callerKey, epURL, pErr := s.authorizeAndVerifyRoute(ctx, caller, targetAgentID, hdr, method, pathAndQuery, rawBody)
	if pErr != nil {
		return a2a.Task{}, pErr
	}
	rec, err := s.db.GetTaskVisible(ctx, taskID, caller.OrgID, caller.Role == store.RoleAdmin)
	if err != nil || rec.TargetAgentID != target.ID {
		return a2a.Task{}, a2a.ErrTaskNotFound("task not found")
	}
	if caller.Role != store.RoleAdmin && rec.CallerOrgID != caller.OrgID {
		return a2a.Task{}, a2a.ErrTaskNotFound("task not found")
	}
	if a2a.TaskState(rec.State).IsTerminal() {
		return a2a.Task{}, a2a.ErrTaskNotCancelable("task is already in terminal state " + rec.State)
	}

	canceled, _, statusCode, err := s.client.CancelTask(ctx, epURL, target.ID, taskID, rec.Tenant)
	if err != nil {
		return a2a.Task{}, a2a.ErrInvalidAgentResponse(fmt.Sprintf("upstream cancel failed (HTTP %d): %v", statusCode, err))
	}
	ev := a2a.StreamResponse{
		StatusUpdate: &a2a.TaskStatusUpdateEvent{
			TaskID:    canceled.ID,
			ContextID: canceled.ContextID,
			Status:    canceled.Status,
		},
	}
	_ = s.persistTaskSnapshot(ctx, caller, callerKey.AgentID, target, canceled, "status_update", ev)
	s.publish(canceled.ID, ev)
	s.recordAudit(ctx, "agent", callerKey.AgentID, caller.OrgID, "a2a.cancel_task", "task", canceled.ID, "allowed",
		map[string]any{"targetAgentId": target.ID})
	return *canceled, nil
}

// SubscribeToTask implements canonical GET SubscribeToTask SSE streaming scoped to caller org.
// Returns UnsupportedOperationError (-32004) if the task is already in a terminal state.
func (s *Service) SubscribeToTask(ctx context.Context, caller store.AuthIdentity, targetAgentID, taskID string) (a2a.Task, <-chan a2a.StreamResponse, func(), *a2a.ProtocolError) {
	if targetAgentID != "" {
		if _, err := s.reg.GetAgent(ctx, caller, targetAgentID); err != nil {
			return a2a.Task{}, nil, nil, mapRegistryErrToA2A(err)
		}
	}
	rec, err := s.db.GetTaskVisible(ctx, taskID, caller.OrgID, caller.Role == store.RoleAdmin)
	if err != nil || (targetAgentID != "" && rec.TargetAgentID != targetAgentID) {
		return a2a.Task{}, nil, nil, a2a.ErrTaskNotFound("task not found")
	}
	task := recordToA2ATask(rec)
	if task.Status.State.IsTerminal() {
		return a2a.Task{}, nil, nil, a2a.ErrUnsupportedOperation("cannot subscribe to terminal task")
	}
	ch, unsub, ok := s.subscribe(taskID)
	if !ok {
		return a2a.Task{}, nil, nil, a2a.ErrUnsupportedOperation("too many active subscribers for task")
	}
	return task, ch, unsub, nil
}

// HandleJSONRPC dispatches canonical A2A v1.0.1 JSON-RPC 2.0 requests routed through the Hub.
func (s *Service) HandleJSONRPC(
	ctx context.Context,
	caller store.AuthIdentity,
	targetAgentID string,
	hdr registry.AgentRequestHeaders,
	method, pathAndQuery string,
	rawBody []byte,
) (any, json.RawMessage, *a2a.ProtocolError) {
	rpcReq, pErr := a2a.ParseJSONRPCRequest(rawBody)
	if pErr != nil {
		return nil, nil, pErr
	}
	switch rpcReq.Method {
	case a2a.MethodSendMessage:
		if caller.Role == store.RoleDemo {
			return nil, rpcReq.ID, &a2a.ProtocolError{Code: a2a.CodeInvalidRequest, Reason: "DEMO_READ_ONLY", Message: "demo role is read-only", HTTPStatus: http.StatusForbidden, GRPCStatus: "PERMISSION_DENIED"}
		}
		req, pErr := a2a.DecodeSendMessageRequest(rpcReq.Params)
		if pErr != nil {
			return nil, rpcReq.ID, pErr
		}
		target, callerKey, epURL, pErr := s.authorizeAndVerifyRoute(ctx, caller, targetAgentID, hdr, method, pathAndQuery, rawBody)
		if pErr != nil {
			return nil, rpcReq.ID, pErr
		}
		rpcResp, _, statusCode, err := s.client.CallJSONRPC(ctx, epURL, target.ID, req.Tenant, a2a.MethodSendMessage, req)
		if err != nil {
			return nil, rpcReq.ID, a2a.ErrInvalidAgentResponse(fmt.Sprintf("upstream JSON-RPC failed (HTTP %d): %v", statusCode, err))
		}
		if rpcResp.Error != nil {
			return nil, rpcReq.ID, &a2a.ProtocolError{
				Code:       rpcResp.Error.Code,
				Reason:     "UPSTREAM_ERROR",
				Message:    rpcResp.Error.Message,
				HTTPStatus: http.StatusBadRequest,
				GRPCStatus: "FAILED_PRECONDITION",
			}
		}
		resultBytes, _ := json.Marshal(rpcResp.Result)
		var out a2a.SendMessageResponse
		if err := json.Unmarshal(resultBytes, &out); err != nil {
			return nil, rpcReq.ID, a2a.ErrInvalidAgentResponse("invalid upstream SendMessageResponse")
		}
		if out.Task != nil {
			_ = s.persistTaskSnapshot(ctx, caller, callerKey.AgentID, target, out.Task, "task", a2a.StreamResponse{Task: out.Task})
			if s.trust != nil && out.Task.Status.State.IsTerminal() {
				_, _ = s.trust.IssueReceiptAndVerify(ctx, out.Task.ID)
			}
			s.publish(out.Task.ID, a2a.StreamResponse{Task: out.Task})
			s.recordAudit(ctx, "agent", callerKey.AgentID, caller.OrgID, "a2a.send_message_jsonrpc", "task", out.Task.ID, "allowed",
				map[string]any{"targetAgentId": target.ID, "state": string(out.Task.Status.State)})
		}
		return out, rpcReq.ID, nil

	case a2a.MethodGetTask:
		var req a2a.GetTaskRequest
		if pErr := a2a.DecodeJSONStrict(rpcReq.Params, &req); pErr != nil {
			return nil, rpcReq.ID, pErr
		}
		task, pErr := s.GetTask(ctx, caller, targetAgentID, req.ID)
		return task, rpcReq.ID, pErr

	case a2a.MethodListTasks:
		var req a2a.ListTasksRequest
		if len(rpcReq.Params) > 0 {
			if pErr := a2a.DecodeJSONStrict(rpcReq.Params, &req); pErr != nil {
				return nil, rpcReq.ID, pErr
			}
		}
		ps := 50
		if req.PageSize != nil {
			ps = *req.PageSize
		}
		res, pErr := s.ListTasks(ctx, caller, targetAgentID, req.ContextID, string(req.Status), ps)
		return res, rpcReq.ID, pErr

	case a2a.MethodCancelTask:
		var req a2a.CancelTaskRequest
		if pErr := a2a.DecodeJSONStrict(rpcReq.Params, &req); pErr != nil {
			return nil, rpcReq.ID, pErr
		}
		task, pErr := s.CancelTask(ctx, caller, targetAgentID, req.ID, hdr, method, pathAndQuery, rawBody)
		return task, rpcReq.ID, pErr

	case a2a.MethodGetExtendedAgentCard:
		return nil, rpcReq.ID, a2a.ErrExtendedCardNotConfigured()

	case a2a.MethodCreatePushConfig, a2a.MethodGetPushConfig, a2a.MethodListPushConfigs, a2a.MethodDeletePushConfig:
		return nil, rpcReq.ID, a2a.ErrPushNotificationNotSupported()

	case a2a.MethodSendStreamingMessage, a2a.MethodSubscribeToTask:
		return nil, rpcReq.ID, a2a.ErrUnsupportedOperation("use HTTP+JSON SSE binding for streaming and GET SubscribeToTask")

	default:
		return nil, rpcReq.ID, a2a.ErrMethodNotFound(rpcReq.Method)
	}
}

func (s *Service) authorizeAndVerifyRoute(
	ctx context.Context,
	caller store.AuthIdentity,
	targetAgentID string,
	hdr registry.AgentRequestHeaders,
	method, pathAndQuery string,
	rawBody []byte,
) (store.AgentRecord, store.AgentKeyRecord, string, *a2a.ProtocolError) {
	target, err := s.reg.GetAgent(ctx, caller, targetAgentID)
	if err != nil {
		return store.AgentRecord{}, store.AgentKeyRecord{}, "", mapRegistryErrToA2A(err)
	}
	if target.Status != "active" {
		_ = s.db.RecordSecurityEvent(ctx, store.SecurityEvent{
			Severity:   "warn",
			Category:   "routing",
			OrgID:      caller.OrgID,
			AgentID:    target.ID,
			Outcome:    "blocked",
			ReasonCode: "TARGET_AGENT_INACTIVE",
			Summary:    fmt.Sprintf("Blocked A2A call to %s agent %s", target.Status, target.ID),
			CreatedAt:  time.Now().UTC().Format(time.RFC3339),
		})
		return store.AgentRecord{}, store.AgentKeyRecord{}, "", &a2a.ProtocolError{
			Code:       a2a.CodeUnsupportedOperation,
			Reason:     "TARGET_AGENT_INACTIVE",
			Message:    fmt.Sprintf("target agent is %s", target.Status),
			HTTPStatus: http.StatusForbidden,
			GRPCStatus: "PERMISSION_DENIED",
		}
	}
	// Operational recovery never overrides trust eligibility: always check reputation trustState
	// independently of agents.status and fail closed if the trust snapshot cannot be read.
	if s.trust != nil {
		snap, tErr := s.trust.GetOrComputeSnapshot(ctx, target.ID)
		if tErr != nil {
			return store.AgentRecord{}, store.AgentKeyRecord{}, "", a2a.ErrInternal("failed to verify target trust eligibility")
		}
		if snap.TrustState == reputation.StateQuarantined {
			_ = s.db.RecordSecurityEvent(ctx, store.SecurityEvent{
				Severity:   "warn",
				Category:   "routing",
				OrgID:      caller.OrgID,
				AgentID:    target.ID,
				Outcome:    "blocked",
				ReasonCode: "TARGET_AGENT_QUARANTINED",
				Summary:    fmt.Sprintf("Blocked A2A call to trust-quarantined agent %s (operational status %s)", target.ID, target.Status),
				CreatedAt:  time.Now().UTC().Format(time.RFC3339),
			})
			return store.AgentRecord{}, store.AgentKeyRecord{}, "", &a2a.ProtocolError{
				Code:       a2a.CodeUnsupportedOperation,
				Reason:     "TARGET_AGENT_QUARANTINED",
				Message:    "target agent trust state is QUARANTINED",
				HTTPStatus: http.StatusForbidden,
				GRPCStatus: "PERMISSION_DENIED",
			}
		}
	}
	callerKey, err := s.reg.VerifySignedAgentRequest(ctx, hdr, method, pathAndQuery, target.ID, rawBody, caller.OrgID)
	if err != nil {
		return store.AgentRecord{}, store.AgentKeyRecord{}, "", mapRegistryErrToA2A(err)
	}
	epURL := primaryEndpointURL(target)
	if epURL == "" {
		return store.AgentRecord{}, store.AgentKeyRecord{}, "", a2a.ErrInvalidAgentResponse("target agent has no endpoint configured")
	}
	return target, callerKey, epURL, nil
}

func (s *Service) persistTaskSnapshot(
	ctx context.Context,
	caller store.AuthIdentity,
	callerAgentID string,
	target store.AgentRecord,
	t *a2a.Task,
	eventType string,
	evPayload a2a.StreamResponse,
) error {
	now := time.Now().UTC().Format(time.RFC3339)
	statusTS := t.Status.Timestamp
	if statusTS == "" {
		statusTS = now
	}
	var msgPtr *string
	if t.Status.Message != nil {
		raw, _ := json.Marshal(t.Status.Message)
		s := string(raw)
		msgPtr = &s
	}
	artJSON, _ := json.Marshal(t.Artifacts)
	if string(artJSON) == "null" {
		artJSON = []byte("[]")
	}
	histJSON, _ := json.Marshal(t.History)
	if string(histJSON) == "null" {
		histJSON = []byte("[]")
	}
	metaJSON, _ := json.Marshal(t.Metadata)
	if string(metaJSON) == "null" {
		metaJSON = []byte("{}")
	}

	assignStatus := "active"
	switch t.Status.State {
	case a2a.TaskStateCompleted:
		assignStatus = "completed"
	case a2a.TaskStateFailed, a2a.TaskStateRejected:
		assignStatus = "failed"
	case a2a.TaskStateCanceled:
		assignStatus = "canceled"
	}

	callerAssignID, _ := crypto.RandomTokenHex(8)
	execAssignID, _ := crypto.RandomTokenHex(8)
	assignments := []store.TaskAssignmentRecord{
		{ID: "asg_" + callerAssignID, TaskID: t.ID, AgentID: callerAgentID, Role: "caller", Status: assignStatus, AssignedAt: now, UpdatedAt: now},
		{ID: "asg_" + execAssignID, TaskID: t.ID, AgentID: target.ID, Role: "executor", Status: assignStatus, AssignedAt: now, UpdatedAt: now},
	}

	payloadJSON, _ := json.Marshal(evPayload)
	evRec := &store.TaskEventRecord{
		TaskID:      t.ID,
		EventType:   eventType,
		PayloadJSON: string(payloadJSON),
		CreatedAt:   now,
	}

	return s.db.UpsertTaskWithAssignmentsTx(ctx, store.TaskRecord{
		ID:                t.ID,
		ContextID:         t.ContextID,
		Tenant:            target.Tenant,
		CallerAgentID:     callerAgentID,
		CallerOrgID:       caller.OrgID,
		TargetAgentID:     target.ID,
		TargetOrgID:       target.OrgID,
		State:             string(t.Status.State),
		StatusMessageJSON: msgPtr,
		StatusTimestamp:   statusTS,
		ArtifactsJSON:     string(artJSON),
		HistoryJSON:       string(histJSON),
		MetadataJSON:      string(metaJSON),
		CreatedAt:         now,
		UpdatedAt:         now,
	}, assignments, evRec)
}

func (s *Service) subscribe(taskID string) (chan a2a.StreamResponse, func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.subs[taskID]) >= maxSubscribersPerTask {
		return nil, nil, false
	}
	ch := make(chan a2a.StreamResponse, 16)
	if s.subs[taskID] == nil {
		s.subs[taskID] = make(map[chan a2a.StreamResponse]struct{})
	}
	s.subs[taskID][ch] = struct{}{}
	unsub := func() {
		s.mu.Lock()
		if m, ok := s.subs[taskID]; ok {
			if _, exists := m[ch]; exists {
				delete(m, ch)
				close(ch)
			}
			if len(m) == 0 {
				delete(s.subs, taskID)
			}
		}
		s.mu.Unlock()
	}
	return ch, unsub, true
}

func (s *Service) publish(taskID string, ev a2a.StreamResponse) {
	s.mu.RLock()
	list := make([]chan a2a.StreamResponse, 0, len(s.subs[taskID]))
	for ch := range s.subs[taskID] {
		list = append(list, ch)
	}
	s.mu.RUnlock()

	for _, ch := range list {
		select {
		case ch <- ev:
		default:
		}
	}
	terminal := (ev.Task != nil && ev.Task.Status.State.IsTerminal()) ||
		(ev.StatusUpdate != nil && ev.StatusUpdate.Status.State.IsTerminal())
	if terminal {
		s.mu.Lock()
		for ch := range s.subs[taskID] {
			close(ch)
		}
		delete(s.subs, taskID)
		s.mu.Unlock()
	}
}

func (s *Service) recordAudit(ctx context.Context, actorType, actorID, orgID, action, targetType, targetID, outcome string, details map[string]any) {
	raw := "{}"
	if details != nil {
		if b, err := json.Marshal(details); err == nil {
			raw = string(b)
		}
	}
	_ = s.db.RecordAuditEvent(ctx, store.AuditEvent{
		ActorType:   actorType,
		ActorID:     actorID,
		OrgID:       orgID,
		Action:      action,
		TargetType:  targetType,
		TargetID:    targetID,
		Outcome:     outcome,
		DetailsJSON: raw,
		CreatedAt:   time.Now().UTC().Format(time.RFC3339),
	})
}

func primaryEndpointURL(rec store.AgentRecord) string {
	for _, ep := range rec.Endpoints {
		if ep.IsPrimary {
			return ep.URL
		}
	}
	if len(rec.Endpoints) > 0 {
		return rec.Endpoints[0].URL
	}
	return ""
}

func recordToA2ATask(r store.TaskRecord) a2a.Task {
	t := a2a.Task{
		ID:        r.ID,
		ContextID: r.ContextID,
		Status: a2a.TaskStatus{
			State:     a2a.TaskState(r.State),
			Timestamp: r.StatusTimestamp,
		},
	}
	if r.StatusMessageJSON != nil && *r.StatusMessageJSON != "" {
		var m a2a.Message
		if json.Unmarshal([]byte(*r.StatusMessageJSON), &m) == nil {
			t.Status.Message = &m
		}
	}
	if r.ArtifactsJSON != "" && r.ArtifactsJSON != "[]" {
		_ = json.Unmarshal([]byte(r.ArtifactsJSON), &t.Artifacts)
	}
	if r.HistoryJSON != "" && r.HistoryJSON != "[]" {
		_ = json.Unmarshal([]byte(r.HistoryJSON), &t.History)
	}
	if r.MetadataJSON != "" && r.MetadataJSON != "{}" {
		_ = json.Unmarshal([]byte(r.MetadataJSON), &t.Metadata)
	}
	return t
}

func appendOrUpdateArtifact(list []a2a.Artifact, art a2a.Artifact, appendMode bool) []a2a.Artifact {
	for i := range list {
		if list[i].ArtifactID == art.ArtifactID {
			if appendMode {
				list[i].Parts = append(list[i].Parts, art.Parts...)
			} else {
				list[i] = art
			}
			return list
		}
	}
	return append(list, art)
}

func mapRegistryErrToA2A(err error) *a2a.ProtocolError {
	var svcErr *registry.ServiceError
	if errors.As(err, &svcErr) {
		grpcStatus := "INTERNAL"
		code := a2a.CodeInvalidRequest
		switch svcErr.Status {
		case http.StatusNotFound:
			grpcStatus = "NOT_FOUND"
			code = a2a.CodeTaskNotFound
		case http.StatusUnauthorized:
			grpcStatus = "UNAUTHENTICATED"
		case http.StatusForbidden:
			grpcStatus = "PERMISSION_DENIED"
		case http.StatusServiceUnavailable:
			grpcStatus = "UNAVAILABLE"
			code = a2a.CodeInternalError
		}
		return &a2a.ProtocolError{
			Code:       code,
			Reason:     svcErr.Code,
			Message:    svcErr.Message,
			HTTPStatus: svcErr.Status,
			GRPCStatus: grpcStatus,
		}
	}
	msg := strings.TrimSpace(err.Error())
	if msg == "" {
		msg = "internal error"
	}
	return a2a.ErrInternal(msg)
}
