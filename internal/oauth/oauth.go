package oauth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// TokenInfo holds cached OAuth token data.
type TokenInfo struct {
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
	TokenType    string    `json:"token_type"`
}

// Provider handles OAuth2 token lifecycle.
type Provider struct {
	Name         string
	ProviderType string // "azure" or "generic"
	TenantID     string
	ClientID     string
	ClientSecret string
	Scopes       []string
	TokenURL     string
	CachePath    string
	KeyPath      string

	mu    sync.Mutex
	token *TokenInfo
}

type OAuthStore struct {
	providers map[string]*Provider
	keyPath   string
	mu        sync.RWMutex
}

func NewOAuthStore(keyPath string) *OAuthStore {
	return &OAuthStore{
		providers: make(map[string]*Provider),
		keyPath:   keyPath,
	}
}

func (s *OAuthStore) AddProvider(p *Provider) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p.KeyPath = s.keyPath
	s.providers[p.Name] = p
}

func (s *OAuthStore) GetToken(name string) (string, error) {
	s.mu.RLock()
	p, ok := s.providers[name]
	s.mu.RUnlock()
	if !ok {
		return "", fmt.Errorf("oauth provider not found: %s", name)
	}
	return p.GetAccessToken()
}

func (p *Provider) tokenURL() string {
	if p.TokenURL != "" {
		return p.TokenURL
	}
	if p.ProviderType == "azure" {
		return fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", p.TenantID)
	}
	return ""
}

func (p *Provider) GetAccessToken() (string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	// Try loading from cache
	if p.token == nil {
		p.loadCache()
	}

	// Check if token is still valid (with 5 min buffer)
	if p.token != nil && time.Now().Add(5*time.Minute).Before(p.token.ExpiresAt) {
		return p.token.AccessToken, nil
	}

	// Need to refresh or get new token
	if p.token != nil && p.token.RefreshToken != "" {
		if err := p.refreshToken(); err == nil {
			return p.token.AccessToken, nil
		}
	}

	// Client credentials flow
	if err := p.clientCredentialsGrant(); err != nil {
		return "", fmt.Errorf("oauth token acquisition failed: %w", err)
	}

	return p.token.AccessToken, nil
}

func (p *Provider) clientCredentialsGrant() error {
	tokenURL := p.tokenURL()
	if tokenURL == "" {
		return fmt.Errorf("no token URL configured for provider %s", p.Name)
	}

	data := url.Values{}
	data.Set("grant_type", "client_credentials")
	data.Set("client_id", p.ClientID)
	data.Set("client_secret", p.ClientSecret)
	if len(p.Scopes) > 0 {
		data.Set("scope", strings.Join(p.Scopes, " "))
	}

	resp, err := http.PostForm(tokenURL, data)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	if resp.StatusCode != 200 {
		return fmt.Errorf("token endpoint returned %d: %s", resp.StatusCode, string(body))
	}

	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		TokenType    string `json:"token_type"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return err
	}

	p.token = &TokenInfo{
		AccessToken:  tokenResp.AccessToken,
		RefreshToken: tokenResp.RefreshToken,
		ExpiresAt:    time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second),
		TokenType:    tokenResp.TokenType,
	}

	return p.saveCache()
}

func (p *Provider) refreshToken() error {
	tokenURL := p.tokenURL()
	if tokenURL == "" {
		return fmt.Errorf("no token URL configured")
	}

	data := url.Values{}
	data.Set("grant_type", "refresh_token")
	data.Set("refresh_token", p.token.RefreshToken)
	data.Set("client_id", p.ClientID)
	data.Set("client_secret", p.ClientSecret)

	resp, err := http.PostForm(tokenURL, data)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	if resp.StatusCode != 200 {
		return fmt.Errorf("refresh failed: %d", resp.StatusCode)
	}

	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int    `json:"expires_in"`
		TokenType    string `json:"token_type"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return err
	}

	p.token = &TokenInfo{
		AccessToken:  tokenResp.AccessToken,
		RefreshToken: tokenResp.RefreshToken,
		ExpiresAt:    time.Now().Add(time.Duration(tokenResp.ExpiresIn) * time.Second),
		TokenType:    tokenResp.TokenType,
	}

	if p.token.RefreshToken == "" {
		p.token.RefreshToken = tokenResp.RefreshToken
	}

	return p.saveCache()
}

func (p *Provider) loadCache() {
	if p.CachePath == "" {
		return
	}

	data, err := os.ReadFile(p.CachePath)
	if err != nil {
		return
	}

	content := strings.TrimSpace(string(data))
	if !strings.HasPrefix(content, "sg1:") {
		return
	}

	plaintext, err := decryptData(content, p.KeyPath)
	if err != nil {
		return
	}

	var token TokenInfo
	if err := json.Unmarshal(plaintext, &token); err != nil {
		return
	}
	p.token = &token
}

func (p *Provider) saveCache() error {
	if p.CachePath == "" || p.token == nil {
		return nil
	}

	dir := filepath.Dir(p.CachePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	data, err := json.Marshal(p.token)
	if err != nil {
		return err
	}

	encrypted, err := encryptData(data, p.KeyPath)
	if err != nil {
		return err
	}

	return os.WriteFile(p.CachePath, []byte(encrypted), 0600)
}

func encryptData(plaintext []byte, keyPath string) (string, error) {
	key, err := os.ReadFile(keyPath)
	if err != nil {
		return "", err
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}

	ciphertext := aead.Seal(nonce, nonce, plaintext, nil)
	return "sg1:" + hex.EncodeToString(ciphertext), nil
}

func decryptData(encoded string, keyPath string) ([]byte, error) {
	if !strings.HasPrefix(encoded, "sg1:") {
		return nil, fmt.Errorf("invalid format")
	}

	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}

	data, err := hex.DecodeString(encoded[4:])
	if err != nil {
		return nil, err
	}

	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}

	if len(data) < aead.NonceSize() {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce := data[:aead.NonceSize()]
	ciphertext := data[aead.NonceSize():]

	return aead.Open(nil, nonce, ciphertext, nil)
}
