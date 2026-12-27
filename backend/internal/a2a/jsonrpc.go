package a2a

import (
	"encoding/json"
	"net/http"
)

const JSONRPCVersion = "2.0"

// Canonical JSON-RPC 2.0 method names from lf.a2a.v1.A2AService.
const (
	MethodSendMessage          = "SendMessage"
	MethodSendStreamingMessage = "SendStreamingMessage"
	MethodGetTask              = "GetTask"
	MethodListTasks            = "ListTasks"
	MethodCancelTask           = "CancelTask"
	MethodSubscribeToTask      = "SubscribeToTask"
	MethodGetExtendedAgentCard = "GetExtendedAgentCard"
	MethodCreatePushConfig     = "CreateTaskPushNotificationConfig"
	MethodGetPushConfig        = "GetTaskPushNotificationConfig"
	MethodListPushConfigs      = "ListTaskPushNotificationConfigs"
	MethodDeletePushConfig     = "DeleteTaskPushNotificationConfig"
)

type JSONRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type JSONRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

type JSONRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *JSONRPCError   `json:"error,omitempty"`
}

func WriteJSONRPCResult(w http.ResponseWriter, id json.RawMessage, result any) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", MediaTypeA2AJSON)
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(JSONRPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Result:  result,
	})
}

func WriteJSONRPCError(w http.ResponseWriter, id json.RawMessage, pErr *ProtocolError) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", MediaTypeA2AJSON)
	// Per A2A JSON-RPC binding, protocol errors are returned in the JSON-RPC error object.
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(JSONRPCResponse{
		JSONRPC: JSONRPCVersion,
		ID:      id,
		Error: &JSONRPCError{
			Code:    pErr.Code,
			Message: pErr.Message,
			Data: map[string]string{
				"reason": pErr.Reason,
				"domain": ErrorDomain,
			},
		},
	})
}

// ParseJSONRPCRequest parses and strictly validates a JSON-RPC 2.0 request envelope.
func ParseJSONRPCRequest(raw []byte) (JSONRPCRequest, *ProtocolError) {
	var req JSONRPCRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return JSONRPCRequest{}, &ProtocolError{
			Code:       CodeParseError,
			Reason:     "PARSE_ERROR",
			Message:    "invalid JSON-RPC payload",
			HTTPStatus: http.StatusBadRequest,
			GRPCStatus: "INVALID_ARGUMENT",
		}
	}
	if req.JSONRPC != JSONRPCVersion || req.Method == "" {
		return JSONRPCRequest{}, ErrInvalidRequest("jsonrpc must be \"2.0\" and method is required")
	}
	return req, nil
}
