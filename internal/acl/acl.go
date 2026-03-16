package acl

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/BurntSushi/toml"
	"github.com/dalurness/secretgate/internal/config"
	"github.com/dalurness/secretgate/internal/template"
)

type AgentConfig struct {
	Agents []Agent `toml:"agents"`
}

type Agent struct {
	ID             string   `toml:"id"`
	AllowedSecrets []string `toml:"allowed_secrets"`
	AllowedOAuth   []string `toml:"allowed_oauth"`
}

type ACL struct {
	mu     sync.RWMutex
	agents map[string]*Agent
	path   string
}

func New(path string) *ACL {
	return &ACL{
		agents: make(map[string]*Agent),
		path:   path,
	}
}

func (a *ACL) Load() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	path := a.path
	if path == "" {
		path = config.DefaultAgentsPath()
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // No agents config is fine
		}
		return fmt.Errorf("reading agents config: %w", err)
	}

	var cfg AgentConfig
	if _, err := toml.Decode(string(data), &cfg); err != nil {
		return fmt.Errorf("parsing agents config: %w", err)
	}

	a.agents = make(map[string]*Agent)
	for i := range cfg.Agents {
		agent := cfg.Agents[i]
		a.agents[agent.ID] = &agent
	}
	return nil
}

func (a *ACL) Save() error {
	a.mu.RLock()
	defer a.mu.RUnlock()

	path := a.path
	if path == "" {
		path = config.DefaultAgentsPath()
	}

	cfg := AgentConfig{}
	for _, agent := range a.agents {
		cfg.Agents = append(cfg.Agents, *agent)
	}

	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	enc := toml.NewEncoder(f)
	return enc.Encode(cfg)
}

// CheckAccess verifies an agent has access to all referenced secrets.
func (a *ACL) CheckAccess(agentID string, refs []template.SecretRef) error {
	a.mu.RLock()
	defer a.mu.RUnlock()

	agent, ok := a.agents[agentID]
	if !ok {
		return fmt.Errorf("unknown agent: %s", agentID)
	}

	for _, ref := range refs {
		fullRef := ref.Key + "@" + ref.Store
		if !matchesAny(fullRef, ref, agent.AllowedSecrets) {
			return fmt.Errorf("agent %s is not permitted to use %s", agentID, fullRef)
		}
	}
	return nil
}

// CheckOAuthAccess verifies agent can use an OAuth store.
func (a *ACL) CheckOAuthAccess(agentID, oauthStore string) error {
	a.mu.RLock()
	defer a.mu.RUnlock()

	agent, ok := a.agents[agentID]
	if !ok {
		return fmt.Errorf("unknown agent: %s", agentID)
	}

	for _, allowed := range agent.AllowedOAuth {
		if allowed == oauthStore || allowed == "*" {
			return nil
		}
	}
	return fmt.Errorf("agent %s is not permitted to use oauth store %s", agentID, oauthStore)
}

func matchesAny(fullRef string, ref template.SecretRef, rules []string) bool {
	for _, rule := range rules {
		if rule == "*" {
			return true
		}
		if rule == fullRef {
			return true
		}
		// Wildcard: *@store
		if strings.HasPrefix(rule, "*@") && rule[2:] == ref.Store {
			return true
		}
		// Wildcard: key@*
		if strings.HasSuffix(rule, "@*") && rule[:len(rule)-2] == ref.Key {
			return true
		}
	}
	return false
}

func (a *ACL) HasAgent(id string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	_, ok := a.agents[id]
	return ok
}

func (a *ACL) GetAgent(id string) *Agent {
	a.mu.RLock()
	defer a.mu.RUnlock()
	agent, ok := a.agents[id]
	if !ok {
		return nil
	}
	cp := *agent
	return &cp
}

func (a *ACL) ListAgents() []Agent {
	a.mu.RLock()
	defer a.mu.RUnlock()
	result := make([]Agent, 0, len(a.agents))
	for _, agent := range a.agents {
		result = append(result, *agent)
	}
	return result
}

func (a *ACL) AddAgent(agent Agent) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.agents[agent.ID] = &agent
}

func (a *ACL) UpdateAgent(agent Agent) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.agents[agent.ID]; !ok {
		return fmt.Errorf("agent not found: %s", agent.ID)
	}
	a.agents[agent.ID] = &agent
	return nil
}

func (a *ACL) RemoveAgent(id string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.agents[id]; !ok {
		return fmt.Errorf("agent not found: %s", id)
	}
	delete(a.agents, id)
	return nil
}
