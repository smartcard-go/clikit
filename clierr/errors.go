// Package clierr maps CLI errors to stable process exit codes and
// user-facing error explanations.
package clierr

import (
	"context"
	"errors"
	"fmt"
)

// Stable process exit codes shared across smartcard-go CLIs.
const (
	ExitOK          = 0
	ExitError       = 1
	ExitUsage       = 2
	ExitNoCard      = 3
	ExitAuth        = 4
	ExitNotVerified = 5
	ExitRevoked     = 6
	ExitInterrupted = 130
)

// Sentinel errors for CLI exit code classification.
var (
	ErrNoCard      = errors.New("no card found")
	ErrNoTerminal  = errors.New("no terminal available")
	ErrWrongSecret = errors.New("wrong secret")
	ErrNotVerified = errors.New("signature does not verify")
	ErrRevoked     = errors.New("certificate revoked")
)

// UsageError marks invalid command-line arguments or flag combinations.
type UsageError struct{ Msg string }

func (e UsageError) Error() string { return e.Msg }

// Usage returns a formatted UsageError.
func Usage(format string, args ...any) error { return UsageError{Msg: fmt.Sprintf(format, args...)} }

// Explained wraps an underlying error with a human-readable message.
type Explained struct {
	Msg string
	Err error
}

func (e Explained) Error() string { return e.Msg }
func (e Explained) Unwrap() error { return e.Err }

// Explain wraps err with a user-facing message.
func Explain(msg string, err error) error { return Explained{Msg: msg, Err: err} }

// Reason returns the user-facing message for err, preferring any Explained wrapper.
func Reason(err error) string {
	if err == nil {
		return ""
	}
	if e, ok := errors.AsType[Explained](err); ok {
		return e.Msg
	}
	return err.Error()
}

// Classifier maps domain-specific errors to an exit code.
type Classifier func(error) (int, bool)

// ExitCode maps err to a stable process exit code, consulting any domain
// classifiers before falling back to ExitError.
func ExitCode(err error, classifiers ...Classifier) int {
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, context.Canceled):
		return ExitInterrupted
	case errors.As(err, new(UsageError)):
		return ExitUsage
	case errors.Is(err, ErrNoCard):
		return ExitNoCard
	case errors.Is(err, ErrWrongSecret), errors.Is(err, ErrNoTerminal):
		return ExitAuth
	case errors.Is(err, ErrRevoked):
		return ExitRevoked
	case errors.Is(err, ErrNotVerified):
		return ExitNotVerified
	}
	for _, fn := range classifiers {
		if fn != nil {
			if code, ok := fn(err); ok {
				return code
			}
		}
	}
	return ExitError
}
