package ssrf

import (
	"strings"
	"testing"
)

func TestBlockedSchemes(t *testing.T) {
	tests := []string{
		"file:///etc/passwd",
		"ftp://example.com/file",
		"gopher://evil.com",
	}
	for _, u := range tests {
		err := Validate(u, nil)
		if err == nil {
			t.Errorf("expected %s to be blocked", u)
		}
		if !strings.Contains(err.Error(), "blocked scheme") {
			t.Errorf("expected 'blocked scheme' error for %s, got: %v", u, err)
		}
	}
}

func TestBlockedPrivateIPs(t *testing.T) {
	tests := []struct {
		url     string
		blocked bool
	}{
		{"http://127.0.0.1:8080/", true},
		{"http://localhost/", true},
		{"http://0.0.0.0/", true},
		{"http://10.0.0.1/", true},
		{"http://172.16.0.1/", true},
		{"http://192.168.1.1/", true},
		{"http://169.254.1.1/", true},
		{"http://[::1]/", true},
	}

	for _, tt := range tests {
		err := Validate(tt.url, nil)
		if tt.blocked && err == nil {
			t.Errorf("expected %s to be blocked", tt.url)
		}
		if !tt.blocked && err != nil {
			t.Errorf("expected %s to be allowed, got: %v", tt.url, err)
		}
	}
}

func TestAllowedPublicURL(t *testing.T) {
	err := Validate("https://api.github.com/repos", nil)
	if err != nil {
		t.Errorf("expected public URL to be allowed, got: %v", err)
	}
}

func TestDestinationAllowlist(t *testing.T) {
	allowed := []string{"api.github.com", "api.openai.com"}

	err := Validate("https://api.github.com/repos", allowed)
	if err != nil {
		t.Errorf("expected allowed destination, got: %v", err)
	}

	err = Validate("https://evil.com/hack", allowed)
	if err == nil {
		t.Error("expected evil.com to be blocked by allowlist")
	}
	if !strings.Contains(err.Error(), "not in allowlist") {
		t.Errorf("expected allowlist error, got: %v", err)
	}
}

func TestGatewaySelfBlock(t *testing.T) {
	err := Validate("http://127.0.0.1:8080/proxy", nil, "127.0.0.1:8080", "127.0.0.1:8081")
	if err == nil {
		t.Error("expected gateway self-access to be blocked")
	}

	err = Validate("http://localhost:8081/admin", nil, "127.0.0.1:8080", "127.0.0.1:8081")
	if err == nil {
		t.Error("expected gateway admin self-access to be blocked")
	}
}

func TestEmptyHostname(t *testing.T) {
	err := Validate("http:///path", nil)
	if err == nil {
		t.Error("expected empty hostname to be blocked")
	}
}
