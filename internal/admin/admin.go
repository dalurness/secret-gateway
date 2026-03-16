package admin

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"github.com/dalurness/secretgate/internal/acl"
	"github.com/dalurness/secretgate/internal/store"
)

type Handler struct {
	Registry      *store.SecretRegistry
	ACL           *acl.ACL
	AdminToken    string
	CLIGetEnabled bool
	Logger        *slog.Logger
	mux           *http.ServeMux
}

func NewHandler(registry *store.SecretRegistry, aclMgr *acl.ACL, adminToken string, cliGetEnabled bool, logger *slog.Logger) *Handler {
	h := &Handler{
		Registry:      registry,
		ACL:           aclMgr,
		AdminToken:    adminToken,
		CLIGetEnabled: cliGetEnabled,
		Logger:        logger,
		mux:           http.NewServeMux(),
	}
	h.mux.HandleFunc("/admin/secrets", h.handleSecrets)
	h.mux.HandleFunc("/admin/secrets/", h.handleSecret)
	h.mux.HandleFunc("/admin/stores", h.handleStores)
	h.mux.HandleFunc("/admin/agents", h.handleAgents)
	h.mux.HandleFunc("/admin/agents/", h.handleAgent)
	h.mux.HandleFunc("/admin/status", h.handleStatus)
	return h
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Bearer token auth
	if h.AdminToken != "" {
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") || auth[7:] != h.AdminToken {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
	}
	h.mux.ServeHTTP(w, r)
}

func (h *Handler) handleSecrets(w http.ResponseWriter, r *http.Request) {
	storeName := r.URL.Query().Get("store")
	allStores := r.URL.Query().Get("all") == "true"

	switch r.Method {
	case http.MethodGet:
		// List secrets
		if allStores {
			result, err := h.Registry.ListAll()
			if err != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, result)
			return
		}

		var keys []string
		var err error
		if storeName != "" {
			keys, err = h.Registry.ListFromStore(storeName)
		} else {
			keys, err = h.Registry.List()
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"keys": keys})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (h *Handler) handleSecret(w http.ResponseWriter, r *http.Request) {
	// Extract key from path: /admin/secrets/{key}
	key := strings.TrimPrefix(r.URL.Path, "/admin/secrets/")
	if key == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "key is required"})
		return
	}

	storeName := r.URL.Query().Get("store")

	switch r.Method {
	case http.MethodGet:
		if !h.CLIGetEnabled {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "cli_get_enabled is false"})
			return
		}
		var val string
		var err error
		if storeName != "" {
			val, err = h.Registry.GetFromStore(key, storeName)
		} else {
			val, err = h.Registry.Get(key)
		}
		if err != nil {
			status := http.StatusInternalServerError
			if err == store.ErrNotFound {
				status = http.StatusNotFound
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"value": val})

	case http.MethodPut:
		body, err := io.ReadAll(io.LimitReader(r.Body, 1*1024*1024))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read body"})
			return
		}

		var req struct {
			Value string `json:"value"`
		}
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}

		if storeName != "" {
			err = h.Registry.SetInStore(key, req.Value, storeName)
		} else {
			err = h.Registry.Set(key, req.Value)
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		h.Logger.Info("secret set", slog.String("key", key))
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})

	case http.MethodDelete:
		var err error
		if storeName != "" {
			err = h.Registry.DeleteFromStore(key, storeName)
		} else {
			err = h.Registry.Delete(key)
		}
		if err != nil {
			status := http.StatusInternalServerError
			if err == store.ErrNotFound {
				status = http.StatusNotFound
			}
			writeJSON(w, status, map[string]string{"error": err.Error()})
			return
		}
		h.Logger.Info("secret deleted", slog.String("key", key))
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (h *Handler) handleStores(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	stores := h.Registry.Stores()
	names := make([]string, len(stores))
	for i, s := range stores {
		names[i] = s.Name()
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"stores": names})
}

func (h *Handler) handleAgents(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		agents := h.ACL.ListAgents()
		writeJSON(w, http.StatusOK, map[string]interface{}{"agents": agents})

	case http.MethodPost:
		body, err := io.ReadAll(io.LimitReader(r.Body, 1*1024*1024))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read body"})
			return
		}

		var agent acl.Agent
		if err := json.Unmarshal(body, &agent); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}

		if agent.ID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "agent id is required"})
			return
		}

		h.ACL.AddAgent(agent)
		if err := h.ACL.Save(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		h.Logger.Info("agent added", slog.String("id", agent.ID))
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (h *Handler) handleAgent(w http.ResponseWriter, r *http.Request) {
	agentID := strings.TrimPrefix(r.URL.Path, "/admin/agents/")
	if agentID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "agent id is required"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		agent := h.ACL.GetAgent(agentID)
		if agent == nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "agent not found"})
			return
		}
		writeJSON(w, http.StatusOK, agent)

	case http.MethodPut:
		body, err := io.ReadAll(io.LimitReader(r.Body, 1*1024*1024))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "failed to read body"})
			return
		}

		var agent acl.Agent
		if err := json.Unmarshal(body, &agent); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
			return
		}
		agent.ID = agentID

		if err := h.ACL.UpdateAgent(agent); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		if err := h.ACL.Save(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		h.Logger.Info("agent updated", slog.String("id", agentID))
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})

	case http.MethodDelete:
		if err := h.ACL.RemoveAgent(agentID); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		if err := h.ACL.Save(); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		h.Logger.Info("agent removed", slog.String("id", agentID))
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})

	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}

	stores := h.Registry.Stores()
	storeNames := make([]string, len(stores))
	for i, s := range stores {
		storeNames[i] = s.Name()
	}

	agents := h.ACL.ListAgents()
	agentIDs := make([]string, len(agents))
	for i, a := range agents {
		agentIDs[i] = a.ID
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status": "running",
		"stores": storeNames,
		"agents": agentIDs,
	})
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
