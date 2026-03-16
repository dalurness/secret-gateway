package logging

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestSecretScrubbing(t *testing.T) {
	var buf bytes.Buffer
	logger, handler := Setup(&buf, "debug")

	// Register secret values
	handler.AddSecretValue("ghp_super_secret_token_123")
	handler.AddSecretValue("sk-openai-key-456")

	// Log messages that contain secret values
	logger.Info("proxy request",
		slog.String("auth", "Bearer ghp_super_secret_token_123"),
		slog.String("url", "https://api.github.com"),
	)

	output := buf.String()

	// Secret values must NOT appear in logs
	if strings.Contains(output, "ghp_super_secret_token_123") {
		t.Errorf("secret value leaked in log output: %s", output)
	}

	// REDACTED should appear instead
	if !strings.Contains(output, "[REDACTED]") {
		t.Errorf("expected [REDACTED] in log output: %s", output)
	}

	// Non-secret values should be preserved
	if !strings.Contains(output, "api.github.com") {
		t.Errorf("expected api.github.com in log output: %s", output)
	}
}

func TestSecretScrubbingInMessage(t *testing.T) {
	var buf bytes.Buffer
	logger, handler := Setup(&buf, "debug")

	handler.AddSecretValue("my-secret-value")

	logger.Info("processing my-secret-value request")

	output := buf.String()
	if strings.Contains(output, "my-secret-value") {
		t.Errorf("secret value leaked in log message: %s", output)
	}
	if !strings.Contains(output, "[REDACTED]") {
		t.Errorf("expected [REDACTED] in log message: %s", output)
	}
}

func TestNoSecretsSafeOutput(t *testing.T) {
	var buf bytes.Buffer
	logger, _ := Setup(&buf, "debug")

	logger.Info("normal operation", slog.String("method", "POST"))

	output := buf.String()
	if !strings.Contains(output, "normal operation") {
		t.Errorf("expected normal message in output: %s", output)
	}
	if strings.Contains(output, "[REDACTED]") {
		t.Error("unexpected [REDACTED] in output without secrets")
	}
}

func TestMultipleSecretsInSameField(t *testing.T) {
	var buf bytes.Buffer
	logger, handler := Setup(&buf, "debug")

	handler.AddSecretValue("secret1")
	handler.AddSecretValue("secret2")

	logger.Info("test",
		slog.String("data", "contains secret1 and secret2"),
	)

	output := buf.String()
	if strings.Contains(output, "secret1") || strings.Contains(output, "secret2") {
		t.Errorf("secret values leaked: %s", output)
	}
}
