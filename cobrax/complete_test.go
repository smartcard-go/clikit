package cobrax_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
)

func TestExtendedCompletionsAndMain(t *testing.T) {
	root := &cobra.Command{Use: "demo", SilenceErrors: true, SilenceUsage: true}
	root.PersistentFlags().String("config", "", "config path")

	sub := &cobra.Command{
		Use:               "import <FILE>",
		Args:              cobra.ExactArgs(1),
		ValidArgsFunction: cobrax.CompleteArgs(cobrax.CompleteFilesArg("pem", "crt")),
		RunE:              func(*cobra.Command, []string) error { return nil },
	}
	sub.Flags().String("dir", "", "output dir")
	sub.Flags().String("account", "", "account name")
	root.AddCommand(sub)

	cobrax.RegisterFlagCompletions(root, map[string]cobrax.CompletionFunc{
		"config": cobrax.CompleteFileExts("yaml", "toml", "json"),
		"dir":    cobrax.CompleteDirs(),
		"account": cobrax.CompleteDynamicList(time.Second, func(ctx context.Context) ([]string, error) {
			if _, ok := ctx.Deadline(); !ok {
				return nil, errors.New("expected bounded deadline")
			}
			return []string{"GitHub:alice\tTOTP", "Corp:vpn\tTOTP"}, nil
		}),
	})

	// 1. Flag file-extension completion on --config.
	var out, errBuf bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&errBuf)
	if err := cobrax.Execute(t.Context(), root, []string{"__complete", "--config", ""}, &errBuf); err != nil {
		t.Fatalf("__complete --config: %v", err)
	}
	if !strings.Contains(out.String(), "yaml") || !strings.Contains(out.String(), ":8") {
		t.Fatalf("expected FilterFileExt (:8) with yaml, got:\n%s", out.String())
	}

	// 2. Dynamic completion on --account.
	out.Reset()
	if err := cobrax.Execute(t.Context(), root, []string{"__complete", "import", "--account", ""}, &errBuf); err != nil {
		t.Fatalf("__complete --account: %v", err)
	}
	if !strings.Contains(out.String(), "GitHub:alice") {
		t.Fatalf("expected live account completion, got:\n%s", out.String())
	}

	// 3. Positional file-extension completion on `import <TAB>`.
	out.Reset()
	if err := cobrax.Execute(t.Context(), root, []string{"__complete", "import", ""}, &errBuf); err != nil {
		t.Fatalf("__complete import: %v", err)
	}
	if !strings.Contains(out.String(), "pem") || !strings.Contains(out.String(), ":8") {
		t.Fatalf("expected pem FilterFileExt (:8), got:\n%s", out.String())
	}

	// 4. cobrax.Main handles errors and exit codes cleanly.
	errBuf.Reset()
	bad := &cobra.Command{
		Use:           "bad",
		SilenceErrors: true,
		SilenceUsage:  true,
		RunE:          func(*cobra.Command, []string) error { return clierr.ErrNoCard },
	}
	bad.SetErr(&errBuf)
	if code := cobrax.Main(bad, nil); code != clierr.ExitNoCard {
		t.Fatalf("Main exit = %d, want %d", code, clierr.ExitNoCard)
	}
	if !strings.Contains(errBuf.String(), "bad: no card found") {
		t.Fatalf("unexpected stderr: %q", errBuf.String())
	}
}
