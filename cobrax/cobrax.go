// Package cobrax provides shared Cobra execution, missing-argument help
// rendering, example attachment, reader matching, and shell completion helpers
// for smartcard-go CLIs.
package cobrax

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/smartcard-go/clikit/clierr"
)

// ErrHelpShown is returned by [Execute] after printing a subcommand's help menu
// because required positional arguments were omitted. Its exit code is
// [clierr.ExitUsage] and its message is empty so Main does not print a
// redundant error line.
var ErrHelpShown = clierr.Usage("")

// Main runs root with args under SIGINT cancellation, writes any non-silent
// error to root.ErrOrStderr(), and returns a stable [clierr] exit code.
func Main(root *cobra.Command, args []string, classifiers ...clierr.Classifier) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return MainContext(ctx, root, args, classifiers...)
}

// MainContext runs root with args under ctx, writes any non-silent error to
// root.ErrOrStderr(), and returns a stable [clierr] exit code.
func MainContext(ctx context.Context, root *cobra.Command, args []string, classifiers ...clierr.Classifier) int {
	errOut := root.ErrOrStderr()
	err := Execute(ctx, root, args, errOut)
	if err == nil {
		return clierr.ExitOK
	}
	if errors.Is(err, ErrHelpShown) {
		return clierr.ExitUsage
	}
	if !errors.Is(err, context.Canceled) {
		if msg := clierr.Reason(err); msg != "" {
			_, _ = fmt.Fprintf(errOut, "%s: %s\n", root.Name(), msg)
		}
	}
	return clierr.ExitCode(err, classifiers...)
}

// Execute runs root with args under ctx. If a command requiring positional
// arguments is invoked with zero arguments, Execute writes that subcommand's
// help menu to errOut and returns [ErrHelpShown]. Other Cobra syntax errors
// are normalized to [clierr.UsageError] pointing to the subcommand's help.
func Execute(ctx context.Context, root *cobra.Command, args []string, errOut io.Writer) error {
	root.SetArgs(args)
	cmd, err := root.ExecuteContextC(ctx)
	if err == nil {
		return nil
	}
	if cmd == nil {
		cmd = root
	}
	if isMissingArgsError(err) {
		if errOut != nil {
			cmd.SetOut(errOut)
		}
		_ = cmd.Help()
		return ErrHelpShown
	}
	return NormalizeError(cmd, err)
}

func isMissingArgsError(err error) bool {
	msg := err.Error()
	return (strings.HasPrefix(msg, "accepts ") && strings.HasSuffix(msg, "received 0")) ||
		(strings.HasPrefix(msg, "requires at least ") && strings.HasSuffix(msg, "only received 0"))
}

var cobraRequiredFlag = regexp.MustCompile(`^required flag\(s\) "([^"]+)" not set$`)

// NormalizeError converts common Cobra/pflag syntax errors into
// [clierr.UsageError] referencing cmd.CommandPath().
func NormalizeError(cmd *cobra.Command, err error) error {
	if err == nil || clierr.ExitCode(err) == clierr.ExitUsage {
		return err
	}
	msg := err.Error()
	if m := cobraRequiredFlag.FindStringSubmatch(msg); m != nil {
		names := strings.ReplaceAll(m[1], `"`, "")
		return clierr.Usage("--%s is needed", strings.ReplaceAll(names, ", ", " and --"))
	}
	for _, prefix := range []string{
		"unknown command ",
		"unknown flag: ",
		"unknown shorthand flag: ",
		"flag needs an argument: ",
		"invalid argument ",
		"accepts ",
		"requires ",
		"unknown help topic ",
	} {
		if strings.HasPrefix(msg, prefix) {
			return clierr.Usage("%s; see %s --help", msg, cmd.CommandPath())
		}
	}
	return err
}

// ArgCompleter returns completion candidates for a single positional argument.
type ArgCompleter func() ([]string, cobra.ShellCompDirective)

// CompleteArgs builds a Cobra ValidArgsFunction completing each positional
// argument in turn and disabling file completion beyond the last argument.
func CompleteArgs(completers ...ArgCompleter) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(_ *cobra.Command, args []string, _ string) ([]string, cobra.ShellCompDirective) {
		if len(args) < len(completers) {
			return completers[len(args)]()
		}
		return nil, cobra.ShellCompDirectiveNoFileComp
	}
}

// CompleteFiles enables default shell filename completion for a positional arg.
func CompleteFiles() ([]string, cobra.ShellCompDirective) {
	return nil, cobra.ShellCompDirectiveDefault
}

// CompleteStatic returns a Cobra flag/arg completion function yielding items
// in order without filename fallback.
func CompleteStatic(items ...string) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	cp := append([]string(nil), items...)
	return func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return cp, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveKeepOrder
	}
}

// CompleteReaders returns a Cobra flag completion function backed by list,
// which typically wraps pcsc.Readers.
func CompleteReaders(list func() ([]string, error)) func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
	return func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		if list == nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		readers, err := list()
		if err != nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		out := make([]string, len(readers))
		for i, r := range readers {
			out[i] = fmt.Sprintf("%s\treader %d", r, i)
		}
		return out, cobra.ShellCompDirectiveNoFileComp
	}
}

// ApplyNoFileCompletions walks root and attaches [cobra.NoFileCompletions] to
// every runnable leaf command that accepts no positional arguments and does not
// already define a ValidArgsFunction, preventing shells from offering random
// files on commands such as `info`, `readers`, or `status`.
func ApplyNoFileCompletions(root *cobra.Command) {
	var walk func(*cobra.Command)
	walk = func(c *cobra.Command) {
		if c.Runnable() && c.ValidArgsFunction == nil && c.Args != nil {
			if c.Args(c, nil) == nil && c.Args(c, []string{"_"}) != nil {
				c.ValidArgsFunction = cobra.NoFileCompletions
			}
		}
		for _, sub := range c.Commands() {
			walk(sub)
		}
	}
	walk(root)
}

// AttachExamples walks root and populates Command.Example for every command
// whose relative path (e.g. "objects show") is present in examples.
func AttachExamples(root *cobra.Command, examples map[string]string) {
	var walk func(c *cobra.Command, path []string)
	walk = func(c *cobra.Command, path []string) {
		if ex, ok := examples[strings.Join(path, " ")]; ok {
			c.Example = "  " + strings.ReplaceAll(ex, "\n", "\n  ")
		}
		for _, sub := range c.Commands() {
			walk(sub, append(path, sub.Name()))
		}
	}
	walk(root, nil)
}

// SelectReader chooses a single reader from readers matching selector (after
// trimming surrounding whitespace) by:
//  1. exact name match
//  2. non-negative numeric index (0..len(readers)-1)
//  3. unique case-insensitive substring match
//
// Returns a [clierr.UsageError] if selector matches zero or multiple readers.
func SelectReader(readers []string, selector string) (string, error) {
	if len(readers) == 0 {
		return "", clierr.Explain("no smartcard readers attached", clierr.ErrNoCard)
	}
	selector = strings.TrimSpace(selector)
	for _, r := range readers {
		if r == selector {
			return r, nil
		}
	}
	if i, err := strconv.Atoi(selector); err == nil {
		if i < 0 || i >= len(readers) {
			return "", clierr.Usage("no reader %d (valid range: 0..%d)", i, len(readers)-1)
		}
		return readers[i], nil
	}
	lower := strings.ToLower(selector)
	var matches []string
	for _, r := range readers {
		if strings.Contains(strings.ToLower(r), lower) {
			matches = append(matches, r)
		}
	}
	switch len(matches) {
	case 0:
		return "", clierr.Usage("no reader matches %q", selector)
	case 1:
		return matches[0], nil
	default:
		return "", clierr.Usage("%q matches multiple readers: %s", selector, strings.Join(matches, ", "))
	}
}

// MatchReader reports whether reader matches selector (exact name or
// case-insensitive substring, or numeric index when index >= 0 and selector is
// an integer). Empty selector matches every reader.
func MatchReader(reader, selector string, index int) bool {
	selector = strings.TrimSpace(selector)
	if selector == "" {
		return true
	}
	if reader == selector {
		return true
	}
	if i, err := strconv.Atoi(selector); err == nil && index >= 0 {
		return i == index
	}
	return strings.Contains(strings.ToLower(reader), strings.ToLower(selector))
}
