package registry

import (
	"encoding/json"

	"trustmesh/internal/crypto"
	"trustmesh/internal/store"
)

type IssueChallengeRequest struct {
	AgentName string `json:"agentName"`
	PublicKey string `json:"publicKey"`
}

type IssueChallengeResponse struct {
	Nonce     string `json:"nonce"`
	OrgID     string `json:"orgId"`
	AgentName string `json:"agentName"`
	ExpiresAt int64  `json:"expiresAt"`
}

type CapabilityInput struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Tags        []string `json:"tags"`
}

type EndpointInput struct {
	URL             string `json:"url"`
	ProtocolBinding string `json:"protocolBinding"`
	ProtocolVersion string `json:"protocolVersion"`
	IsPrimary       bool   `json:"isPrimary"`
}

type RegisterAgentRequest struct {
	Name           string                    `json:"name"`
	Description    string                    `json:"description"`
	OwnerName      string                    `json:"ownerName"`
	Category       string                    `json:"category"`
	Tenant         string                    `json:"tenant"`
	Visibility     string                    `json:"visibility"`
	TTLSeconds     int                       `json:"ttlSeconds"`
	PublicKey      string                    `json:"publicKey"`
	ChallengeNonce string                    `json:"challengeNonce"`
	PoPSignature   string                    `json:"popSignature"`
	AgentCard      json.RawMessage           `json:"agentCard"`
	CardSignature  crypto.AgentCardSignature `json:"cardSignature"`
	Capabilities   []CapabilityInput         `json:"capabilities"`
	Endpoints      []EndpointInput           `json:"endpoints"`
}

type HeartbeatRequest struct {
	Availability string `json:"availability"`
	TTLSeconds   int    `json:"ttlSeconds"`
}

type RotateKeyRequest struct {
	NewPublicKey  string                    `json:"newPublicKey"`
	OldKeyID      string                    `json:"oldKeyId"`
	Timestamp     string                    `json:"timestamp"`
	Nonce         string                    `json:"nonce"`
	OldSignature  string                    `json:"oldSignature"`
	NewSignature  string                    `json:"newSignature"`
	AgentCard     json.RawMessage           `json:"agentCard"`
	CardSignature crypto.AgentCardSignature `json:"cardSignature"`
}

type BlockAgentRequest struct {
	Status     string `json:"status"` // blocked | quarantined | active | revoked
	RevokeKeys bool   `json:"revokeKeys"`
	Reason     string `json:"reason"`
}

type AgentRequestHeaders struct {
	AgentID   string
	KeyID     string
	Timestamp string
	Nonce     string
	Signature string
	Tenant    string
}

type DiscoverQuery struct {
	Capability string
	Tag        string
	Category   string
	Query      string
	Status     string
	Visibility string
	Verified   *bool
	Available  *bool
}

type AgentCardResponse struct {
	AgentID       string                    `json:"agentId"`
	Card          json.RawMessage           `json:"card"`
	CardSHA256    string                    `json:"cardSha256"`
	JWSVerified   bool                      `json:"jwsVerified"`
	JWSKeyID      string                    `json:"jwsKeyId"`
	CardSignature crypto.AgentCardSignature `json:"cardSignature"`
	UpdatedAt     string                    `json:"updatedAt"`
}

type ServiceError struct {
	Code    string
	Message string
	Status  int
}

func (e *ServiceError) Error() string { return e.Message }

func errBadRequest(code, msg string) error {
	return &ServiceError{Code: code, Message: msg, Status: 400}
}
func errUnauthorized(code, msg string) error {
	return &ServiceError{Code: code, Message: msg, Status: 401}
}
func errForbidden(code, msg string) error {
	return &ServiceError{Code: code, Message: msg, Status: 403}
}
func errNotFound(code, msg string) error {
	return &ServiceError{Code: code, Message: msg, Status: 404}
}
func errConflict(code, msg string) error {
	return &ServiceError{Code: code, Message: msg, Status: 409}
}

func isAdmin(caller store.AuthIdentity) bool {
	return caller.Role == store.RoleAdmin
}
