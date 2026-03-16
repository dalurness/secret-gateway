package logging

import (
	"context"
	"io"
	"log/slog"
	"regexp"
	"strings"
)

var templateRe = regexp.MustCompile(`\{\{\s*.+?\s*\}\}`)

// SecretScrubHandler wraps a slog.Handler to ensure secret values never appear in logs.
// It replaces resolved secret values with their template form or [REDACTED].
type SecretScrubHandler struct {
	inner   slog.Handler
	secrets []string // known secret values to scrub
}

func NewSecretScrubHandler(inner slog.Handler) *SecretScrubHandler {
	return &SecretScrubHandler{inner: inner}
}

// AddSecretValue adds a secret value to the scrub list.
func (h *SecretScrubHandler) AddSecretValue(val string) {
	if val != "" {
		h.secrets = append(h.secrets, val)
	}
}

func (h *SecretScrubHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *SecretScrubHandler) Handle(ctx context.Context, r slog.Record) error {
	// Scrub secret values from all attributes
	scrubbed := slog.NewRecord(r.Time, r.Level, h.scrub(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		scrubbed.AddAttrs(h.scrubAttr(a))
		return true
	})
	return h.inner.Handle(ctx, scrubbed)
}

func (h *SecretScrubHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	scrubbed := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		scrubbed[i] = h.scrubAttr(a)
	}
	return &SecretScrubHandler{
		inner:   h.inner.WithAttrs(scrubbed),
		secrets: h.secrets,
	}
}

func (h *SecretScrubHandler) WithGroup(name string) slog.Handler {
	return &SecretScrubHandler{
		inner:   h.inner.WithGroup(name),
		secrets: h.secrets,
	}
}

func (h *SecretScrubHandler) scrub(s string) string {
	for _, secret := range h.secrets {
		if secret != "" && strings.Contains(s, secret) {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
		}
	}
	return s
}

func (h *SecretScrubHandler) scrubAttr(a slog.Attr) slog.Attr {
	if a.Value.Kind() == slog.KindString {
		return slog.String(a.Key, h.scrub(a.Value.String()))
	}
	return a
}

// Setup creates a configured slog logger with secret scrubbing.
func Setup(w io.Writer, level string) (*slog.Logger, *SecretScrubHandler) {
	var lvl slog.Level
	switch strings.ToLower(level) {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelWarn
	}

	jsonHandler := slog.NewJSONHandler(w, &slog.HandlerOptions{Level: lvl})
	scrubHandler := NewSecretScrubHandler(jsonHandler)
	logger := slog.New(scrubHandler)
	return logger, scrubHandler
}
