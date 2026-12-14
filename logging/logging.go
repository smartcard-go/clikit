// Package logging configures structured log/slog loggers with automatic
// secret redaction across attribute keys and Redacted log values.
package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
)

const redactedText = "[REDACTED]"

// DefaultSensitiveKeyTokens lists attribute key substrings whose values are
// automatically redacted by NewRedactingHandler.
var DefaultSensitiveKeyTokens = []string{
	"password",
	"passphrase",
	"pin",
	"puk",
	"token",
	"secret",
	"prf",
	"master_key",
	"masterkey",
	"user_key",
	"userkey",
	"private_key",
	"privatekey",
	"authorization",
	"cookie",
	"otp",
	"totp",
	"api_key",
	"apikey",
}

// Config controls slog level and output format.
type Config struct {
	Level  string
	Format string
}

// Redacted marks a string secret so slog and fmt never print its value.
type Redacted string

// LogValue implements slog.LogValuer.
func (Redacted) LogValue() slog.Value {
	return slog.StringValue(redactedText)
}

// String implements fmt.Stringer.
func (Redacted) String() string {
	return redactedText
}

// RedactedBytes marks a byte slice secret so slog and fmt never print its value.
type RedactedBytes []byte

// LogValue implements slog.LogValuer.
func (RedactedBytes) LogValue() slog.Value {
	return slog.StringValue(redactedText)
}

// String implements fmt.Stringer.
func (RedactedBytes) String() string {
	return redactedText
}

// New constructs an *slog.Logger writing to w (typically os.Stderr) wrapped in
// NewRedactingHandler. Any extraSensitiveTokens are merged with
// DefaultSensitiveKeyTokens.
func New(cfg Config, w io.Writer, extraSensitiveTokens ...string) (*slog.Logger, error) {
	if w == nil {
		w = io.Discard
	}
	lvl, err := ParseLevel(cfg.Level)
	if err != nil {
		return nil, err
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var base slog.Handler
	switch strings.ToLower(strings.TrimSpace(cfg.Format)) {
	case "", "text":
		base = slog.NewTextHandler(w, opts)
	case "json":
		base = slog.NewJSONHandler(w, opts)
	default:
		return nil, fmt.Errorf("logging: invalid format %q (want text or json)", cfg.Format)
	}
	return slog.New(NewRedactingHandler(base, extraSensitiveTokens...)), nil
}

// NewRedactingHandler wraps next so any attribute whose key contains a sensitive
// token (case-insensitive) has its value replaced with "[REDACTED]".
func NewRedactingHandler(next slog.Handler, extraSensitiveTokens ...string) slog.Handler {
	tokens := make([]string, 0, len(DefaultSensitiveKeyTokens)+len(extraSensitiveTokens))
	tokens = append(tokens, DefaultSensitiveKeyTokens...)
	for _, tok := range extraSensitiveTokens {
		if t := strings.ToLower(strings.TrimSpace(tok)); t != "" && !slices.Contains(tokens, t) {
			tokens = append(tokens, t)
		}
	}
	return &redactingHandler{
		next:   next,
		tokens: tokens,
	}
}

// ParseLevel parses a slog level name (debug, info, warn, error). Empty defaults to info.
func ParseLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn", "warning":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return slog.LevelInfo, fmt.Errorf("logging: invalid level %q (want debug, info, warn, or error)", level)
	}
}

type redactingHandler struct {
	next   slog.Handler
	tokens []string
}

func (h *redactingHandler) isSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	for _, tok := range h.tokens {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func (h *redactingHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *redactingHandler) Handle(ctx context.Context, r slog.Record) error {
	clean := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		clean.AddAttrs(h.scrubAttr(a))
		return true
	})
	return h.next.Handle(ctx, clean)
}

func (h *redactingHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	scrubbed := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		scrubbed[i] = h.scrubAttr(a)
	}
	return &redactingHandler{next: h.next.WithAttrs(scrubbed), tokens: h.tokens}
}

func (h *redactingHandler) WithGroup(name string) slog.Handler {
	return &redactingHandler{next: h.next.WithGroup(name), tokens: h.tokens}
}

func (h *redactingHandler) scrubAttr(a slog.Attr) slog.Attr {
	if h.isSensitiveKey(a.Key) {
		return slog.String(a.Key, redactedText)
	}
	val := a.Value.Resolve()
	if val.Kind() == slog.KindGroup {
		group := val.Group()
		out := make([]slog.Attr, len(group))
		for i, g := range group {
			out[i] = h.scrubAttr(g)
		}
		return slog.GroupAttrs(a.Key, out...)
	}
	return slog.Attr{Key: a.Key, Value: val}
}
