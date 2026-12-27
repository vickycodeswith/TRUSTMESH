package a2a

import (
	"encoding/json"
	"net/http"
)

// Canonical JSON-RPC 2.0 and A2A v1.0.1 error codes (docs/specification.md §5.4).
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603

	CodeTaskNotFound                   = -32001
	CodeTaskNotCancelable              = -32002
	CodePushNotificationNotSupported   = -32003
	CodeUnsupportedOperation           = -32004
	CodeContentTypeNotSupported        = -32005
	CodeInvalidAgentResponse           = -32006
	CodeExtendedAgentCardNotConfigured = -32007
	CodeExtensionSupportRequired       = -32008
	CodeVersionNotSupported            = -32009

	ErrorDomain = "a2a-protocol.org"
)

// ProtocolError represents a canonical A2A error mappable to HTTP+JSON and JSON-RPC 2.0.
type ProtocolError struct {
	Code       int    `json:"code"`
	Reason     string `json:"reason"`
	Message    string `json:"message"`
	HTTPStatus int    `json:"-"`
	GRPCStatus string `json:"-"`
}

func (e *ProtocolError) Error() string { return e.Message }

// HTTPErrorPayload returns an AIP-193 style google.rpc.Status JSON error body for HTTP+JSON.
func (e *ProtocolError) HTTPErrorPayload() map[string]any {
	return map[string]any{
		"error": map[string]any{
			"code":    e.HTTPStatus,
			"status":  e.GRPCStatus,
			"message": e.Message,
			"details": []map[string]any{
				{
					"@type":  "type.googleapis.com/google.rpc.ErrorInfo",
					"reason": e.Reason,
					"domain": ErrorDomain,
				},
			},
		},
	}
}

func WriteHTTPError(w http.ResponseWriter, err *ProtocolError) {
	w.Header().Set("Content-Type", MediaTypeA2AJSON)
	w.WriteHeader(err.HTTPStatus)
	_ = json.NewEncoder(w).Encode(err.HTTPErrorPayload())
}

func ErrInvalidParams(msg string) *ProtocolError {
	return &ProtocolError{Code: CodeInvalidParams, Reason: "INVALID_PARAMS", Message: msg, HTTPStatus: http.StatusBadRequest, GRPCStatus: "INVALID_ARGUMENT"}
}

func ErrInvalidRequest(msg string) *ProtocolError {
	return &ProtocolError{Code: CodeInvalidRequest, Reason: "INVALID_REQUEST", Message: msg, HTTPStatus: http.StatusBadRequest, GRPCStatus: "INVALID_ARGUMENT"}
}

func ErrMethodNotFound(method string) *ProtocolError {
	return &ProtocolError{Code: CodeMethodNotFound, Reason: "METHOD_NOT_FOUND", Message: "method not found: " + method, HTTPStatus: http.StatusNotFound, GRPCStatus: "UNIMPLEMENTED"}
}

func ErrTaskNotFound(msg string) *ProtocolError {
	if msg == "" {
		msg = "task not found"
	}
	return &ProtocolError{Code: CodeTaskNotFound, Reason: "TASK_NOT_FOUND", Message: msg, HTTPStatus: http.StatusNotFound, GRPCStatus: "NOT_FOUND"}
}

func ErrTaskNotCancelable(msg string) *ProtocolError {
	if msg == "" {
		msg = "task cannot be canceled in its current state"
	}
	return &ProtocolError{Code: CodeTaskNotCancelable, Reason: "TASK_NOT_CANCELABLE", Message: msg, HTTPStatus: http.StatusBadRequest, GRPCStatus: "FAILED_PRECONDITION"}
}

func ErrPushNotificationNotSupported() *ProtocolError {
	return &ProtocolError{Code: CodePushNotificationNotSupported, Reason: "PUSH_NOTIFICATION_NOT_SUPPORTED", Message: "push notifications are not supported", HTTPStatus: http.StatusBadRequest, GRPCStatus: "FAILED_PRECONDITION"}
}

func ErrUnsupportedOperation(msg string) *ProtocolError {
	if msg == "" {
		msg = "operation not supported"
	}
	return &ProtocolError{Code: CodeUnsupportedOperation, Reason: "UNSUPPORTED_OPERATION", Message: msg, HTTPStatus: http.StatusBadRequest, GRPCStatus: "FAILED_PRECONDITION"}
}

func ErrContentTypeNotSupported(msg string) *ProtocolError {
	if msg == "" {
		msg = "content type not supported"
	}
	return &ProtocolError{Code: CodeContentTypeNotSupported, Reason: "CONTENT_TYPE_NOT_SUPPORTED", Message: msg, HTTPStatus: http.StatusBadRequest, GRPCStatus: "INVALID_ARGUMENT"}
}

func ErrInvalidAgentResponse(msg string) *ProtocolError {
	if msg == "" {
		msg = "invalid agent response"
	}
	return &ProtocolError{Code: CodeInvalidAgentResponse, Reason: "INVALID_AGENT_RESPONSE", Message: msg, HTTPStatus: http.StatusInternalServerError, GRPCStatus: "INTERNAL"}
}

func ErrExtendedCardNotConfigured() *ProtocolError {
	return &ProtocolError{Code: CodeExtendedAgentCardNotConfigured, Reason: "EXTENDED_AGENT_CARD_NOT_CONFIGURED", Message: "extended agent card is not configured", HTTPStatus: http.StatusBadRequest, GRPCStatus: "FAILED_PRECONDITION"}
}

func ErrExtensionSupportRequired(msg string) *ProtocolError {
	return &ProtocolError{Code: CodeExtensionSupportRequired, Reason: "EXTENSION_SUPPORT_REQUIRED", Message: msg, HTTPStatus: http.StatusBadRequest, GRPCStatus: "FAILED_PRECONDITION"}
}

func ErrVersionNotSupported(version string) *ProtocolError {
	return &ProtocolError{Code: CodeVersionNotSupported, Reason: "VERSION_NOT_SUPPORTED", Message: "unsupported A2A-Version: " + version + " (supported: 1.0)", HTTPStatus: http.StatusBadRequest, GRPCStatus: "FAILED_PRECONDITION"}
}

func ErrInternal(msg string) *ProtocolError {
	if msg == "" {
		msg = "internal error"
	}
	return &ProtocolError{Code: CodeInternalError, Reason: "INTERNAL_ERROR", Message: msg, HTTPStatus: http.StatusInternalServerError, GRPCStatus: "INTERNAL"}
}
