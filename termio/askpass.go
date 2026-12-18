package termio

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// ErrCanceled is returned when the user dismisses an askpass prompt.
var ErrCanceled = errors.New("prompt canceled")

// FindAskpass returns the resolved path to an askpass executable according to:
//  1. explicit (if non-empty)
//  2. SMARTCARD_ASKPASS environment variable
//  3. SSH_ASKPASS environment variable
//  4. smartcard-askpass on PATH (when a GUI display is available)
//  5. ssh-askpass on PATH (when a GUI display is available)
//
// Returns "" if no suitable askpass binary is found.
func FindAskpass(explicit string) string {
	for _, candidate := range []string{
		strings.TrimSpace(explicit),
		strings.TrimSpace(os.Getenv("SMARTCARD_ASKPASS")),
		strings.TrimSpace(os.Getenv("SSH_ASKPASS")),
	} {
		if candidate == "" {
			continue
		}
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	if !hasDisplay() {
		return ""
	}
	for _, candidate := range []string{"smartcard-askpass", "ssh-askpass"} {
		if path, err := exec.LookPath(candidate); err == nil {
			return path
		}
	}
	return ""
}

func hasDisplay() bool {
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		return true
	}
	return os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

func askpassRequire() string {
	return strings.ToLower(strings.TrimSpace(os.Getenv("SSH_ASKPASS_REQUIRE")))
}

// AskpassSecret runs program using the OpenSSH SSH_ASKPASS contract (with
// SSH_ASKPASS_PROMPT unset) and returns the first line written to stdout.
// Callers must clear the returned slice after use.
func AskpassSecret(ctx context.Context, program, prompt string) ([]byte, error) {
	out, err := runAskpass(ctx, program, prompt, "")
	if err != nil {
		return nil, err
	}
	defer clear(out)
	line := firstLine(out)
	if len(line) == 0 {
		return nil, ErrCanceled
	}
	return bytes.Clone(line), nil
}

// AskpassConfirm runs program with SSH_ASKPASS_PROMPT=confirm.
// It returns true if program exits 0 with empty output or "yes" (case-insensitive).
func AskpassConfirm(ctx context.Context, program, question string) (bool, error) {
	out, err := runAskpass(ctx, program, question, "confirm")
	if errors.Is(err, ErrCanceled) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	ans := strings.TrimSpace(string(firstLine(out)))
	return ans == "" || strings.EqualFold(ans, "yes"), nil
}

func runAskpass(ctx context.Context, program, prompt, hint string) ([]byte, error) {
	if strings.TrimSpace(program) == "" {
		return nil, errors.New("askpass program is empty")
	}
	cmd := exec.CommandContext(ctx, program, prompt) //nolint:gosec // user-configured askpass binary
	cmd.Env = askpassEnv(hint)
	out, err := cmd.Output()
	if err != nil {
		clear(out)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, ErrCanceled
		}
		return nil, fmt.Errorf("askpass %q: %w", program, err)
	}
	return out, nil
}

func askpassEnv(hint string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SSH_ASKPASS_PROMPT=") {
			env = append(env, kv)
		}
	}
	if hint != "" {
		env = append(env, "SSH_ASKPASS_PROMPT="+hint)
	}
	return env
}

func firstLine(b []byte) []byte {
	if i := bytes.IndexAny(b, "\r\n"); i >= 0 {
		return b[:i]
	}
	return b
}
