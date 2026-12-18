// Package termio provides non-echo secret prompts, confirmation prompts,
// hex key parsing, and binary-safe CLI input/output helpers.
package termio

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/smartcard-go/clikit/clierr"
)

// Prompter holds injectable terminal prompt and TTY-detection hooks.
type Prompter struct {
	AskSecret  func(prompt string) ([]byte, error)
	AskConfirm func(question string) bool
	IsTerminal func(io.Writer) bool
}

// NewPrompter returns a Prompter wired to the process's controlling terminal.
func NewPrompter() Prompter {
	return Prompter{
		AskSecret:  DefaultAskSecret,
		AskConfirm: DefaultAskConfirm,
		IsTerminal: DefaultIsTerminal,
	}
}

// DefaultIsTerminal reports whether w is backed by a terminal file descriptor.
func DefaultIsTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// IsTerminalReader reports whether r is backed by a terminal file descriptor.
func IsTerminalReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

// DefaultAskSecret prompts on the controlling terminal without echo, or via an
// askpass program when SSH_ASKPASS_REQUIRE=force or no terminal is available
// (unless SSH_ASKPASS_REQUIRE=never).
func DefaultAskSecret(prompt string) ([]byte, error) {
	req := askpassRequire()
	if req == "force" {
		if prog := FindAskpass(""); prog != "" {
			return AskpassSecret(context.Background(), prog, prompt)
		}
		return nil, clierr.ErrNoTerminal
	}
	in, out, err := openTerminal()
	if err == nil && term.IsTerminal(int(in.Fd())) {
		defer closeTerminal(in, out)
		_, _ = fmt.Fprint(out, prompt)
		b, err := term.ReadPassword(int(in.Fd()))
		_, _ = fmt.Fprintln(out)
		return b, err
	}
	if err == nil {
		closeTerminal(in, out)
	}
	if req != "never" {
		if prog := FindAskpass(""); prog != "" {
			return AskpassSecret(context.Background(), prog, prompt)
		}
	}
	return nil, clierr.ErrNoTerminal
}

// DefaultAskConfirm asks a yes/no question on the controlling terminal, or via
// an askpass program (SSH_ASKPASS_PROMPT=confirm) when forced or headless.
func DefaultAskConfirm(question string) bool {
	req := askpassRequire()
	if req == "force" {
		if prog := FindAskpass(""); prog != "" {
			ok, err := AskpassConfirm(context.Background(), prog, question)
			return err == nil && ok
		}
		return false
	}
	in, out, err := openTerminal()
	if err == nil && term.IsTerminal(int(in.Fd())) {
		defer closeTerminal(in, out)
		_, _ = fmt.Fprintf(out, "%s [y/N] ", question)
		line, _ := bufio.NewReader(in).ReadString('\n')
		return strings.EqualFold(strings.TrimSpace(line), "y") || strings.EqualFold(strings.TrimSpace(line), "yes")
	}
	if err == nil {
		closeTerminal(in, out)
	}
	if req != "never" {
		if prog := FindAskpass(""); prog != "" {
			ok, err := AskpassConfirm(context.Background(), prog, question)
			return err == nil && ok
		}
	}
	return false
}

func closeTerminal(in, out *os.File) {
	_ = in.Close()
	if out != in {
		_ = out.Close()
	}
}

// Secret reads a secret from environment variable env, or prompts via p.AskSecret.
// Callers must clear the returned slice after use.
func (p Prompter) Secret(env, prompt string) ([]byte, error) {
	if env != "" {
		if v, ok := os.LookupEnv(env); ok {
			return []byte(v), nil
		}
	}
	return p.askSecret(env, prompt)
}

// NewSecret reads a new secret from env, or prompts twice on the terminal and
// checks that both entries match.
func (p Prompter) NewSecret(env, prompt string) ([]byte, error) {
	if env != "" {
		if v, ok := os.LookupEnv(env); ok {
			return []byte(v), nil
		}
	}
	first, err := p.askSecret(env, prompt)
	if err != nil {
		return nil, err
	}
	againPrompt := "again: "
	if strings.TrimRight(prompt, ",: \t") != "" {
		againPrompt = "again, " + prompt
	}
	second, err := p.askSecret(env, againPrompt)
	defer clear(second)
	if err != nil {
		clear(first)
		return nil, err
	}
	if !bytes.Equal(first, second) {
		clear(first)
		return nil, clierr.Usage("the two entries do not match")
	}
	return first, nil
}

func (p Prompter) askSecret(env, prompt string) ([]byte, error) {
	ask := p.AskSecret
	if ask == nil {
		ask = DefaultAskSecret
	}
	b, err := ask(prompt)
	if errors.Is(err, clierr.ErrNoTerminal) {
		return nil, clierr.Explain(formatNoTerminal(env, prompt), err)
	}
	return b, err
}

func formatNoTerminal(env, prompt string) string {
	label := strings.TrimRight(prompt, ",: \t")
	msg := "no terminal to ask on"
	if label != "" {
		msg = label + ": " + msg
	}
	if env != "" {
		msg += "; set " + env
	}
	return msg
}

// HexKey reads a hex-encoded symmetric key from env or prompts on the terminal.
func (p Prompter) HexKey(env, what string) ([]byte, error) {
	text, err := p.Secret(env, what+" (hex): ")
	defer clear(text)
	if err != nil {
		return nil, err
	}
	key := make([]byte, hex.DecodedLen(len(text)))
	if _, err := hex.Decode(key, text); err != nil {
		clear(key)
		return nil, fmt.Errorf("the %s is not valid hex: %w", what, err)
	}
	return key, nil
}

// Confirm asks the user before a destructive action unless force is true.
func (p Prompter) Confirm(force bool, question string) error {
	if force {
		return nil
	}
	ask := p.AskConfirm
	if ask == nil {
		ask = DefaultAskConfirm
	}
	if !ask(question) {
		return clierr.Usage("%s; pass --force to proceed", strings.TrimSuffix(question, "?"))
	}
	return nil
}

// Output writes b to outPath (mode 0600) if non-empty, or else to w.
func Output(w io.Writer, outPath string, b []byte) error {
	if outPath != "" {
		return os.WriteFile(outPath, b, 0o600)
	}
	_, err := w.Write(b)
	return err
}

// OutputBinary writes binary bytes, refusing to dump raw bytes directly to a terminal.
func OutputBinary(w io.Writer, isTerm func(io.Writer) bool, outPath string, b []byte) error {
	if outPath == "" && isTerm != nil && isTerm(w) {
		return clierr.Usage("the output is binary: give --out FILE, or redirect it")
	}
	return Output(w, outPath, b)
}

// OutputEncoded writes der as PEM or, when asDER is true, raw binary DER.
func OutputEncoded(w io.Writer, isTerm func(io.Writer) bool, outPath string, asDER bool, pemType string, der []byte) error {
	if asDER {
		return OutputBinary(w, isTerm, outPath, der)
	}
	return Output(w, outPath, pem.EncodeToMemory(&pem.Block{Type: pemType, Bytes: der}))
}

// Input reads bytes from path, or from r when path is "" or "-".
func Input(r io.Reader, cmdPath, path string) ([]byte, error) {
	if path != "" && path != "-" {
		return os.ReadFile(path)
	}
	if path == "" && IsTerminalReader(r) {
		return nil, clierr.Usage("give a FILE, - for standard input, or pipe it in; see %s --help", cmdPath)
	}
	return io.ReadAll(r)
}
