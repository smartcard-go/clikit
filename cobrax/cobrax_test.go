package cobrax_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
)

func TestExecuteMissingArgsShowsHelpAndNoFileCompletions(t *testing.T) {
	root := &cobra.Command{Use: "demo", SilenceErrors: true, SilenceUsage: true}
	show := &cobra.Command{
		Use:   "show ITEM",
		Short: "show an item",
		Args:  cobra.ExactArgs(1),
		RunE:  func(*cobra.Command, []string) error { return nil },
	}
	info := &cobra.Command{
		Use:   "info",
		Short: "show info",
		Args:  cobra.NoArgs,
		RunE:  func(*cobra.Command, []string) error { return nil },
	}
	root.AddCommand(show, info)
	cobrax.AttachExamples(root, map[string]string{"show": "demo show foo"})
	cobrax.ApplyNoFileCompletions(root)

	var outBuf, errBuf bytes.Buffer
	root.SetOut(&outBuf)
	root.SetErr(&errBuf)

	// Missing arg prints subcommand help (including example) to stderr and returns ExitUsage.
	err := cobrax.Execute(t.Context(), root, []string{"show"}, &errBuf)
	if clierr.ExitCode(err) != clierr.ExitUsage || clierr.Reason(err) != "" {
		t.Fatalf("Execute(show) = %v (exit %d), want silent ExitUsage", err, clierr.ExitCode(err))
	}
	if !strings.Contains(errBuf.String(), "Usage:") || !strings.Contains(errBuf.String(), "demo show foo") {
		t.Fatalf("expected subcommand help with example, got:\n%s", errBuf.String())
	}

	// NoArgs command gets NoFileCompletions automatically.
	outBuf.Reset()
	errBuf.Reset()
	root.SetOut(&outBuf)
	if err := cobrax.Execute(t.Context(), root, []string{"__complete", "info", ""}, &errBuf); err != nil {
		t.Fatalf("__complete info: %v", err)
	}
	if !strings.Contains(outBuf.String(), ":4") {
		t.Fatalf("expected ShellCompDirectiveNoFileComp (:4), got:\n%s", outBuf.String())
	}
}

func TestSelectAndMatchReader(t *testing.T) {
	readers := []string{"Alcor Micro AU9540", "Yubico YubiKey OTP+FIDO+CCID", "Identiv SCR3310"}

	if got, err := cobrax.SelectReader(readers, "Yubico YubiKey OTP+FIDO+CCID"); err != nil || got != readers[1] {
		t.Fatalf("exact match = %q, %v", got, err)
	}
	if got, err := cobrax.SelectReader(readers, "1"); err != nil || got != readers[1] {
		t.Fatalf("index match = %q, %v", got, err)
	}
	if got, err := cobrax.SelectReader(readers, "yubikey"); err != nil || got != readers[1] {
		t.Fatalf("substring match = %q, %v", got, err)
	}
	if _, err := cobrax.SelectReader(readers, "9"); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Fatalf("out-of-range index = %v", err)
	}
	if _, err := cobrax.SelectReader(readers, "missing"); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Fatalf("missing match = %v", err)
	}
	if !cobrax.MatchReader(readers[1], "yubikey", 1) || cobrax.MatchReader(readers[0], "yubikey", 0) {
		t.Error("MatchReader substring mismatch")
	}
	if !cobrax.MatchReader(readers[1], "1", 1) || cobrax.MatchReader(readers[0], "1", 0) {
		t.Error("MatchReader index mismatch")
	}

	// Whitespace trimming in SelectReader matches MatchReader behavior.
	if got, err := cobrax.SelectReader(readers, "  0  "); err != nil || got != readers[0] {
		t.Fatalf("trimmed index match = %q, %v", got, err)
	}
	if got, err := cobrax.SelectReader(readers, "  yubikey  "); err != nil || got != readers[1] {
		t.Fatalf("trimmed substring match = %q, %v", got, err)
	}
	if got, err := cobrax.SelectReader(readers, "  Yubico YubiKey OTP+FIDO+CCID  "); err != nil || got != readers[1] {
		t.Fatalf("trimmed exact match = %q, %v", got, err)
	}
	// Whitespace-only selector matches empty-selector behavior: succeeds when unique, errors when ambiguous.
	if got, err := cobrax.SelectReader(readers[:1], "   "); err != nil || got != readers[0] {
		t.Fatalf("whitespace-only single reader = %q, %v", got, err)
	}
	if got, err := cobrax.SelectReader(readers[:1], ""); err != nil || got != readers[0] {
		t.Fatalf("empty single reader = %q, %v", got, err)
	}
	if _, err := cobrax.SelectReader(readers, "   "); clierr.ExitCode(err) != clierr.ExitUsage {
		t.Fatalf("whitespace-only multiple readers = %v, want ExitUsage", err)
	}
	if _, err := cobrax.SelectReader(nil, "   "); clierr.ExitCode(err) != clierr.ExitNoCard {
		t.Fatalf("no readers = %v, want ExitNoCard", err)
	}
}

func TestApplyNoFileCompletions(t *testing.T) {
	noop := func(*cobra.Command, []string) error { return nil }
	customFn := cobrax.CompleteStatic("alpha", "beta")

	root := &cobra.Command{Use: "demo"}
	parent := &cobra.Command{Use: "group", Args: cobra.NoArgs} // non-runnable parent
	childNoArgs := &cobra.Command{Use: "status", Args: cobra.NoArgs, RunE: noop}
	parent.AddCommand(childNoArgs)

	noArgs := &cobra.Command{Use: "noargs", Args: cobra.NoArgs, RunE: noop}
	exact1 := &cobra.Command{Use: "exact1 A", Args: cobra.ExactArgs(1), RunE: noop}
	exact2 := &cobra.Command{Use: "exact2 A B", Args: cobra.ExactArgs(2), RunE: noop}
	min2 := &cobra.Command{Use: "min2 A B...", Args: cobra.MinimumNArgs(2), RunE: noop}
	max1 := &cobra.Command{Use: "max1 [A]", Args: cobra.MaximumNArgs(1), RunE: noop}
	existing := &cobra.Command{
		Use:               "existing",
		Args:              cobra.NoArgs,
		ValidArgsFunction: customFn,
		RunE:              noop,
	}

	root.AddCommand(parent, noArgs, exact1, exact2, min2, max1, existing)
	cobrax.ApplyNoFileCompletions(root)

	for _, cmd := range []*cobra.Command{noArgs, childNoArgs} {
		if cmd.ValidArgsFunction == nil {
			t.Errorf("%s: ValidArgsFunction is nil, want NoFileCompletions", cmd.CommandPath())
			continue
		}
		got, dir := cmd.ValidArgsFunction(cmd, nil, "")
		if len(got) != 0 || dir != cobra.ShellCompDirectiveNoFileComp {
			t.Errorf("%s: completion = (%v, %v), want (nil, NoFileComp)", cmd.CommandPath(), got, dir)
		}
	}

	for _, cmd := range []*cobra.Command{parent, exact1, exact2, min2, max1} {
		if cmd.ValidArgsFunction != nil {
			t.Errorf("%s: ValidArgsFunction was unexpectedly set", cmd.CommandPath())
		}
	}

	got, dir := existing.ValidArgsFunction(existing, nil, "")
	if len(got) != 2 || got[0] != "alpha" || got[1] != "beta" || dir != (cobra.ShellCompDirectiveNoFileComp|cobra.ShellCompDirectiveKeepOrder) {
		t.Errorf("existing ValidArgsFunction was overwritten: got (%v, %v)", got, dir)
	}
}

func TestMainContext(t *testing.T) {
	errDenied := errors.New("denied")
	buildRoot := func(buf *bytes.Buffer) *cobra.Command {
		root := &cobra.Command{
			Use:           "srv",
			SilenceUsage:  true,
			SilenceErrors: true,
			RunE: func(cmd *cobra.Command, args []string) error {
				if len(args) > 0 && args[0] == "wait" {
					<-cmd.Context().Done()
					return cmd.Context().Err()
				}
				return errDenied
			},
		}
		root.SetErr(buf)
		return root
	}

	var buf bytes.Buffer
	code := cobrax.MainContext(t.Context(), buildRoot(&buf), nil, func(err error) (int, bool) {
		if errors.Is(err, errDenied) {
			return clierr.ExitAuth, true
		}
		return 0, false
	})
	if code != clierr.ExitAuth {
		t.Fatalf("MainContext classified exit = %d, want %d", code, clierr.ExitAuth)
	}
	if !strings.Contains(buf.String(), "srv: denied") {
		t.Fatalf("expected error output, got %q", buf.String())
	}

	// Pre-canceled context suppresses error printing (like SIGTERM/SIGINT shutdown).
	buf.Reset()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	code = cobrax.MainContext(ctx, buildRoot(&buf), []string{"wait"})
	if code != clierr.ExitInterrupted {
		t.Fatalf("MainContext canceled code = %d, want %d", code, clierr.ExitInterrupted)
	}
	if buf.Len() != 0 {
		t.Fatalf("expected no stderr output for context.Canceled, got %q", buf.String())
	}
}
