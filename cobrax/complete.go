package cobrax

import (
	"context"
	"time"

	"github.com/spf13/cobra"
)

// DefaultCompletionTimeout bounds live hardware queries during shell tab
// completion so shells never hang if a card or reader is busy.
const DefaultCompletionTimeout = 1500 * time.Millisecond

// CompletionFunc is Cobra's flag and argument completion callback signature.
type CompletionFunc = func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective)

// CompleteFileExts returns a completion function restricting shell filename
// completion to files matching exts (without leading dots, e.g. "pem", "crt").
// With no extensions, default filename completion is used.
func CompleteFileExts(exts ...string) CompletionFunc {
	if len(exts) == 0 {
		return func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
			return nil, cobra.ShellCompDirectiveDefault
		}
	}
	cp := append([]string(nil), exts...)
	return func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return cp, cobra.ShellCompDirectiveFilterFileExt
	}
}

// CompleteFilesArg returns an [ArgCompleter] for [CompleteArgs] that completes
// filenames optionally filtered by exts (without leading dots).
func CompleteFilesArg(exts ...string) ArgCompleter {
	if len(exts) == 0 {
		return CompleteFiles
	}
	cp := append([]string(nil), exts...)
	return func() ([]string, cobra.ShellCompDirective) {
		return cp, cobra.ShellCompDirectiveFilterFileExt
	}
}

// CompleteDirs returns a completion function offering only directories.
func CompleteDirs() CompletionFunc {
	return func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return nil, cobra.ShellCompDirectiveFilterDirs
	}
}

// CompleteDynamic wraps a live hardware or network completion function with a
// bounded context timeout (defaulting to [DefaultCompletionTimeout] when <= 0).
// If fn fails or times out, tab completion degrades silently without file fallback.
func CompleteDynamic(timeout time.Duration, fn func(context.Context, *cobra.Command, []string, string) ([]string, cobra.ShellCompDirective)) CompletionFunc {
	if timeout <= 0 {
		timeout = DefaultCompletionTimeout
	}
	return func(cmd *cobra.Command, args []string, toComplete string) ([]string, cobra.ShellCompDirective) {
		if fn == nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		base := cmd.Context()
		if base == nil {
			base = context.Background()
		}
		ctx, cancel := context.WithTimeout(base, timeout)
		defer cancel()
		return fn(ctx, cmd, args, toComplete)
	}
}

// CompleteDynamicList wraps a simple context-aware candidate lister into a
// bounded-timeout [CompletionFunc] with no filename fallback.
func CompleteDynamicList(timeout time.Duration, list func(context.Context) ([]string, error)) CompletionFunc {
	return CompleteDynamic(timeout, func(ctx context.Context, _ *cobra.Command, _ []string, _ string) ([]string, cobra.ShellCompDirective) {
		if list == nil {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		items, err := list(ctx)
		if err != nil || len(items) == 0 {
			return nil, cobra.ShellCompDirectiveNoFileComp
		}
		return items, cobra.ShellCompDirectiveNoFileComp | cobra.ShellCompDirectiveKeepOrder
	})
}

// RegisterFlagCompletions walks root and registers each completion function in
// flags on every command that declares a matching local or persistent flag.
func RegisterFlagCompletions(root *cobra.Command, flags map[string]CompletionFunc) {
	if root == nil || len(flags) == 0 {
		return
	}
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		for name, fn := range flags {
			if fn == nil {
				continue
			}
			if cmd.Flags().Lookup(name) != nil || cmd.PersistentFlags().Lookup(name) != nil {
				_ = cmd.RegisterFlagCompletionFunc(name, fn)
			}
		}
		for _, sub := range cmd.Commands() {
			walk(sub)
		}
	}
	walk(root)
}
