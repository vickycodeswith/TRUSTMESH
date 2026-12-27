package a2a

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"trustmesh/internal/crypto"
)

// ValidateA2AVersion validates the A2A-Version header value.
// An omitted header is accepted as 1.0 on TRUSTMESH's v1.0.1-only interfaces;
// any explicit version other than "1.0" returns VersionNotSupportedError (-32009).
func ValidateA2AVersion(headerVal string) *ProtocolError {
	v := strings.TrimSpace(headerVal)
	if v == "" || v == ProtocolVersion {
		return nil
	}
	return ErrVersionNotSupported(v)
}

// ValidateAgentCardJSON strictly validates a canonical A2A v1.0.1 AgentCard JSON payload
// (rejecting duplicate keys, v0.3 legacy top-level fields, and missing required fields).
func ValidateAgentCardJSON(raw []byte) (AgentCard, error) {
	members, err := crypto.ParseStrictJSONObject(raw)
	if err != nil {
		return AgentCard{}, fmt.Errorf("invalid agent card json: %w", err)
	}
	// Reject legacy v0.3 fields to prevent mixing v0.3 and v1.0.1 wire formats.
	for _, legacy := range []string{"protocolVersion", "preferredTransport", "additionalInterfaces", "url", "supportsAuthenticatedExtendedCard", "security"} {
		if _, exists := members[legacy]; exists {
			return AgentCard{}, fmt.Errorf("legacy v0.3 AgentCard field %q is not allowed in A2A v1.0.1", legacy)
		}
	}

	var card AgentCard
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&card); err != nil {
		return AgentCard{}, fmt.Errorf("decode agent card: %w", err)
	}

	if err := ValidateAgentCard(card); err != nil {
		return AgentCard{}, err
	}
	return card, nil
}

// ValidateAgentCard checks canonical required fields of lf.a2a.v1.AgentCard.
func ValidateAgentCard(card AgentCard) error {
	if strings.TrimSpace(card.Name) == "" {
		return fmt.Errorf("agentCard.name is required")
	}
	if strings.TrimSpace(card.Description) == "" {
		return fmt.Errorf("agentCard.description is required")
	}
	if strings.TrimSpace(card.Version) == "" {
		return fmt.Errorf("agentCard.version is required")
	}
	if len(card.SupportedInterfaces) == 0 {
		return fmt.Errorf("agentCard.supportedInterfaces must contain at least one interface")
	}
	for i, iface := range card.SupportedInterfaces {
		if strings.TrimSpace(iface.URL) == "" {
			return fmt.Errorf("agentCard.supportedInterfaces[%d].url is required", i)
		}
		if iface.ProtocolBinding != BindingHTTPJSON && iface.ProtocolBinding != BindingJSONRPC && iface.ProtocolBinding != BindingGRPC {
			return fmt.Errorf("agentCard.supportedInterfaces[%d].protocolBinding %q is unsupported", i, iface.ProtocolBinding)
		}
		if iface.ProtocolBinding != BindingGRPC {
			u, err := url.Parse(iface.URL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return fmt.Errorf("agentCard.supportedInterfaces[%d].url must be an absolute http(s) URL", i)
			}
		}
		if strings.TrimSpace(iface.ProtocolVersion) == "" {
			return fmt.Errorf("agentCard.supportedInterfaces[%d].protocolVersion is required", i)
		}
	}
	if len(card.DefaultInputModes) == 0 {
		return fmt.Errorf("agentCard.defaultInputModes must contain at least one media type")
	}
	if len(card.DefaultOutputModes) == 0 {
		return fmt.Errorf("agentCard.defaultOutputModes must contain at least one media type")
	}
	if len(card.Skills) == 0 {
		return fmt.Errorf("agentCard.skills must contain at least one skill")
	}
	for i, sk := range card.Skills {
		if strings.TrimSpace(sk.ID) == "" || strings.TrimSpace(sk.Name) == "" || strings.TrimSpace(sk.Description) == "" {
			return fmt.Errorf("agentCard.skills[%d] requires id, name, and description", i)
		}
		if len(sk.Tags) == 0 {
			return fmt.Errorf("agentCard.skills[%d].tags must contain at least one tag", i)
		}
	}
	for i, ext := range card.Capabilities.Extensions {
		if strings.TrimSpace(ext.URI) == "" {
			return fmt.Errorf("agentCard.capabilities.extensions[%d].uri is required", i)
		}
	}
	return nil
}

// DecodeSendMessageRequest strictly decodes and validates a canonical SendMessageRequest.
func DecodeSendMessageRequest(raw []byte) (SendMessageRequest, *ProtocolError) {
	if _, err := crypto.ParseStrictJSONObject(raw); err != nil {
		return SendMessageRequest{}, ErrInvalidParams("invalid JSON payload: " + err.Error())
	}
	var req SendMessageRequest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return SendMessageRequest{}, ErrInvalidParams("invalid SendMessageRequest: " + err.Error())
	}
	if pErr := ValidateMessage(req.Message); pErr != nil {
		return SendMessageRequest{}, pErr
	}
	if req.Configuration != nil && req.Configuration.HistoryLength != nil && *req.Configuration.HistoryLength < 0 {
		return SendMessageRequest{}, ErrInvalidParams("configuration.historyLength must be >= 0")
	}
	return req, nil
}

// ValidateMessage checks canonical lf.a2a.v1.Message and flattened Part constraints.
func ValidateMessage(msg Message) *ProtocolError {
	if strings.TrimSpace(msg.MessageID) == "" {
		return ErrInvalidParams("message.messageId is required")
	}
	if !msg.Role.IsValid() {
		return ErrInvalidParams("message.role must be ROLE_USER or ROLE_AGENT")
	}
	if len(msg.Parts) == 0 {
		return ErrInvalidParams("message.parts must contain at least one part")
	}
	for i, p := range msg.Parts {
		if pErr := ValidatePart(p); pErr != nil {
			return ErrInvalidParams(fmt.Sprintf("message.parts[%d]: %s", i, pErr.Message))
		}
	}
	return nil
}

// ValidatePart ensures exactly one of text, raw, url, or data is populated.
func ValidatePart(p Part) *ProtocolError {
	count := 0
	if p.Text != nil {
		count++
	}
	if len(p.Raw) > 0 {
		count++
	}
	if p.URL != nil {
		count++
	}
	if len(bytes.TrimSpace(p.Data)) > 0 {
		count++
	}
	if count != 1 {
		return ErrInvalidParams("part must set exactly one of text, raw, url, or data")
	}
	if p.URL != nil {
		u, err := url.Parse(*p.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return ErrInvalidParams("part.url must be an absolute http or https URL")
		}
	}
	return nil
}

// DecodeJSONStrict decodes JSON strictly rejecting unknown fields and duplicate keys.
func DecodeJSONStrict(raw []byte, dst any) *ProtocolError {
	if _, err := crypto.ParseStrictJSONObject(raw); err != nil {
		return ErrInvalidParams("invalid JSON payload: " + err.Error())
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return ErrInvalidParams(err.Error())
	}
	return nil
}
