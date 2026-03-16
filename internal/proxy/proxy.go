package proxy

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/dalurness/secretgate/internal/acl"
	"github.com/dalurness/secretgate/internal/logging"
	"github.com/dalurness/secretgate/internal/oauth"
	"github.com/dalurness/secretgate/internal/ssrf"
	"github.com/dalurness/secretgate/internal/store"
	"github.com/dalurness/secretgate/internal/template"
)

// Request is the JSON envelope sent by agents.
type Request struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
	Body    string            `json:"body"`
}

// Response is the JSON envelope returned to agents.
type Response struct {
	Status  int               `json:"status,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Error   string            `json:"error,omitempty"`
	Detail  string            `json:"detail,omitempty"`
}

// SanitizedHeaders are stripped from responses.
var SanitizedHeaders = []string{
	"authorization",
	"cookie",
	"set-cookie",
	"x-api-key",
	"x-auth-token",
	"x-access-token",
}

type Handler struct {
	Registry            *store.SecretRegistry
	ACL                 *acl.ACL
	OAuthStore          *oauth.OAuthStore
	Logger              *slog.Logger
	ScrubHandler        *logging.SecretScrubHandler
	AllowedDestinations []string
	ProxyAddr           string
	AdminAddr           string
	Client              *http.Client
}

func NewHandler(registry *store.SecretRegistry, aclMgr *acl.ACL, oauthStore *oauth.OAuthStore, logger *slog.Logger, scrubHandler *logging.SecretScrubHandler) *Handler {
	return &Handler{
		Registry:   registry,
		ACL:        aclMgr,
		OAuthStore: oauthStore,
		Logger:     logger,
		ScrubHandler: scrubHandler,
		Client:     &http.Client{Timeout: 60 * time.Second},
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "only POST is supported")
		return
	}

	if r.URL.Path != "/proxy" {
		writeError(w, http.StatusNotFound, "not_found", "use /proxy endpoint")
		return
	}

	// Read and parse request envelope
	body, err := io.ReadAll(io.LimitReader(r.Body, 10*1024*1024)) // 10MB limit
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "failed to read request body")
		return
	}

	var req Request
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid JSON envelope")
		return
	}

	// Validate required fields
	if req.Method == "" || req.URL == "" {
		writeError(w, http.StatusBadRequest, "bad_request", "method and url are required")
		return
	}

	// Extract agent ID
	agentID := r.Header.Get("X-Agent-ID")
	if agentID == "" {
		writeError(w, http.StatusForbidden, "forbidden", "X-Agent-ID header is required")
		return
	}

	// Collect all secret references from the request for ACL check
	allRefs, err := h.collectRefs(&req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}

	// ACL check — reject before resolving any secrets
	if err := h.ACL.CheckAccess(agentID, allRefs); err != nil {
		writeError(w, http.StatusForbidden, "forbidden", err.Error())
		return
	}

	// Log the request with original templates (never resolved values)
	h.Logger.Info("proxy request",
		slog.String("agent", agentID),
		slog.String("method", req.Method),
		slog.String("url", req.URL),
	)

	// Resolve templates
	resolver := h.makeResolver()

	resolvedURL, err := template.Resolve(req.URL, resolver)
	if err != nil {
		writeError(w, http.StatusBadRequest, "resolution_failed", err.Error())
		return
	}

	resolvedHeaders := make(map[string]string)
	for k, v := range req.Headers {
		resolved, err := template.Resolve(v, resolver)
		if err != nil {
			writeError(w, http.StatusBadRequest, "resolution_failed", err.Error())
			return
		}
		resolvedHeaders[k] = resolved
	}

	resolvedBody := req.Body
	if template.ContainsTemplates(req.Body) {
		resolvedBody, err = template.Resolve(req.Body, resolver)
		if err != nil {
			writeError(w, http.StatusBadRequest, "resolution_failed", err.Error())
			return
		}
	}

	// SSRF validation
	if err := ssrf.Validate(resolvedURL, h.AllowedDestinations, h.ProxyAddr, h.AdminAddr); err != nil {
		writeError(w, http.StatusForbidden, "ssrf_blocked", err.Error())
		return
	}

	// Forward request
	var bodyReader io.Reader
	if resolvedBody != "" {
		bodyReader = strings.NewReader(resolvedBody)
	}

	outReq, err := http.NewRequest(req.Method, resolvedURL, bodyReader)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", fmt.Sprintf("invalid request: %v", err))
		return
	}

	for k, v := range resolvedHeaders {
		outReq.Header.Set(k, v)
	}

	resp, err := h.Client.Do(outReq)
	if err != nil {
		writeError(w, http.StatusBadGateway, "upstream_error", err.Error())
		return
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 50*1024*1024)) // 50MB limit
	if err != nil {
		writeError(w, http.StatusBadGateway, "upstream_error", "failed to read upstream response")
		return
	}

	// Build and sanitize response
	respHeaders := make(map[string]string)
	for k, v := range resp.Header {
		if !isSanitizedHeader(k) && len(v) > 0 {
			respHeaders[k] = v[0]
		}
	}

	result := Response{
		Status:  resp.StatusCode,
		Headers: respHeaders,
		Body:    string(respBody),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func (h *Handler) collectRefs(req *Request) ([]template.SecretRef, error) {
	var allRefs []template.SecretRef

	refs, err := template.ExtractRefs(req.URL)
	if err != nil {
		return nil, err
	}
	allRefs = append(allRefs, refs...)

	for _, v := range req.Headers {
		refs, err := template.ExtractRefs(v)
		if err != nil {
			return nil, err
		}
		allRefs = append(allRefs, refs...)
	}

	if template.ContainsTemplates(req.Body) {
		refs, err := template.ExtractRefs(req.Body)
		if err != nil {
			return nil, err
		}
		allRefs = append(allRefs, refs...)
	}

	return allRefs, nil
}

func (h *Handler) makeResolver() template.SecretResolver {
	return func(ref template.SecretRef) (string, error) {
		// Check if it's an OAuth store
		if h.OAuthStore != nil {
			token, err := h.OAuthStore.GetToken(ref.Store)
			if err == nil {
				// Register token for scrubbing
				if h.ScrubHandler != nil {
					h.ScrubHandler.AddSecretValue(token)
				}
				return token, nil
			}
		}

		// Regular secret store
		val, err := h.Registry.GetFromStore(ref.Key, ref.Store)
		if err != nil {
			return "", err
		}

		// Register value for scrubbing
		if h.ScrubHandler != nil {
			h.ScrubHandler.AddSecretValue(val)
		}

		return val, nil
	}
}

func isSanitizedHeader(name string) bool {
	lower := strings.ToLower(name)
	for _, h := range SanitizedHeaders {
		if lower == h {
			return true
		}
	}
	return false
}

func writeError(w http.ResponseWriter, status int, errType, detail string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(Response{
		Error:  errType,
		Detail: detail,
	})
}
