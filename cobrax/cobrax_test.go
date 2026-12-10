package cobrax_test

import (
	"bytes"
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
}
