package a2a

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"trustmesh/internal/crypto"
	"trustmesh/internal/security"
)

const maxClientResponseBytes = int64(4 << 20)

// Client is an SSRF-safe canonical A2A v1.0.1 HTTP+JSON and JSON-RPC 2.0 client.
type Client struct {
	httpClient *http.Client
	bearer     string
	agentID    string
	keyPair    *crypto.KeyPair
	hubKeyPair *crypto.KeyPair
}

func NewClient(validator *security.EndpointValidator, timeout time.Duration) *Client {
	if validator == nil {
		validator = security.NewEndpointValidator(false, nil)
	}
	return &Client{
		httpClient: validator.SafeHTTPClient(timeout),
	}
}

func (c *Client) WithBearer(token string) *Client {
	c.bearer = token
	return c
}

func (c *Client) WithSigner(agentID string, kp crypto.KeyPair) *Client {
	c.agentID = agentID
	copyKP := kp
	c.keyPair = &copyKP
	return c
}

// WithHubSigner configures outbound Hub Ed25519 request signing (TM-Hub-* headers).
func (c *Client) WithHubSigner(kp crypto.KeyPair) *Client {
	copyKP := kp
	c.hubKeyPair = &copyKP
	return c
}

func (c *Client) FetchAgentCard(ctx context.Context, baseURL string) (AgentCard, []byte, error) {
	endpoint := strings.TrimRight(baseURL, "/") + WellKnownAgentCardPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return AgentCard{}, nil, err
	}
	req.Header.Set("Accept", MediaTypeA2AJSON+", application/json")
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return AgentCard{}, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return AgentCard{}, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return AgentCard{}, raw, fmt.Errorf("agent card fetch failed: HTTP %d", resp.StatusCode)
	}
	card, err := ValidateAgentCardJSON(raw)
	if err != nil {
		return AgentCard{}, raw, err
	}
	return card, raw, nil
}

func (c *Client) SendMessage(ctx context.Context, baseURL, targetAgentID string, payload SendMessageRequest) (SendMessageResponse, []byte, int, error) {
	rawReq, err := json.Marshal(payload)
	if err != nil {
		return SendMessageResponse{}, nil, 0, err
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/message:send"
	rawResp, code, err := c.doSigned(ctx, http.MethodPost, endpoint, targetAgentID, payload.Tenant, rawReq)
	if err != nil {
		return SendMessageResponse{}, rawResp, code, err
	}
	if code < 200 || code >= 300 {
		return SendMessageResponse{}, rawResp, code, fmt.Errorf("SendMessage HTTP %d: %s", code, string(rawResp))
	}
	var out SendMessageResponse
	if err := json.Unmarshal(rawResp, &out); err != nil {
		return SendMessageResponse{}, rawResp, code, fmt.Errorf("decode SendMessageResponse: %w", err)
	}
	return out, rawResp, code, nil
}

func (c *Client) SendStreamingMessage(ctx context.Context, baseURL, targetAgentID string, payload SendMessageRequest, onEvent func(StreamResponse) error) (int, error) {
	rawReq, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/message:stream"
	req, err := c.newSignedRequest(ctx, http.MethodPost, endpoint, targetAgentID, payload.Tenant, rawReq)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", MediaTypeSSE)
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, fmt.Errorf("SendStreamingMessage HTTP %d: %s", resp.StatusCode, string(body))
	}
	return resp.StatusCode, ReadSSEStream(resp.Body, onEvent)
}

func (c *Client) CancelTask(ctx context.Context, baseURL, targetAgentID, taskID, tenant string) (*Task, []byte, int, error) {
	rawReq, _ := json.Marshal(CancelTaskRequest{Tenant: tenant, ID: taskID})
	endpoint := strings.TrimRight(baseURL, "/") + "/tasks/" + url.PathEscape(taskID) + ":cancel"
	rawResp, code, err := c.doSigned(ctx, http.MethodPost, endpoint, targetAgentID, tenant, rawReq)
	if err != nil {
		return nil, rawResp, code, err
	}
	if code < 200 || code >= 300 {
		return nil, rawResp, code, fmt.Errorf("CancelTask HTTP %d: %s", code, string(rawResp))
	}
	var task Task
	if err := json.Unmarshal(rawResp, &task); err != nil {
		return nil, rawResp, code, err
	}
	return &task, rawResp, code, nil
}

func (c *Client) CallJSONRPC(ctx context.Context, baseURL, targetAgentID, tenant, method string, params any) (JSONRPCResponse, []byte, int, error) {
	rawParams, err := json.Marshal(params)
	if err != nil {
		return JSONRPCResponse{}, nil, 0, err
	}
	idBytes, _ := json.Marshal("1")
	rawReq, err := json.Marshal(JSONRPCRequest{
		JSONRPC: JSONRPCVersion,
		ID:      idBytes,
		Method:  method,
		Params:  rawParams,
	})
	if err != nil {
		return JSONRPCResponse{}, nil, 0, err
	}
	endpoint := strings.TrimRight(baseURL, "/") + "/jsonrpc"
	rawResp, code, err := c.doSigned(ctx, http.MethodPost, endpoint, targetAgentID, tenant, rawReq)
	if err != nil {
		return JSONRPCResponse{}, rawResp, code, err
	}
	var rpcResp JSONRPCResponse
	if err := json.Unmarshal(rawResp, &rpcResp); err != nil {
		return JSONRPCResponse{}, rawResp, code, fmt.Errorf("decode JSONRPCResponse: %w", err)
	}
	return rpcResp, rawResp, code, nil
}

func (c *Client) doSigned(ctx context.Context, method, endpoint, targetAgentID, tenant string, body []byte) ([]byte, int, error) {
	req, err := c.newSignedRequest(ctx, method, endpoint, targetAgentID, tenant, body)
	if err != nil {
		return nil, 0, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxClientResponseBytes))
	return raw, resp.StatusCode, err
}

func (c *Client) newSignedRequest(ctx context.Context, method, endpoint, targetAgentID, tenant string, body []byte) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", MediaTypeA2AJSON)
	req.Header.Set("Accept", MediaTypeA2AJSON+", application/json")
	req.Header.Set(HeaderVersion, ProtocolVersion)
	req.Header.Set(HeaderExtensions, TrustExtensionURI)
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	if c.keyPair != nil && c.agentID != "" {
		ts := time.Now().UTC().Format(time.RFC3339)
		nonce, err := crypto.RandomUUIDv4()
		if err != nil {
			return nil, err
		}
		sig, err := crypto.SignRequest(*c.keyPair, method, req.URL.RequestURI(), targetAgentID, tenant, ts, nonce, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("TM-Agent-Id", c.agentID)
		req.Header.Set("TM-Key-Id", c.keyPair.KeyID)
		req.Header.Set("TM-Timestamp", ts)
		req.Header.Set("TM-Nonce", nonce)
		req.Header.Set("TM-Signature", sig)
		if tenant != "" {
			req.Header.Set("TM-Tenant", tenant)
		}
	}
	if c.hubKeyPair != nil {
		if err := SignHubRequest(req, *c.hubKeyPair, targetAgentID, body); err != nil {
			return nil, err
		}
	}
	return req, nil
}
