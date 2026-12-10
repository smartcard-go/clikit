package config_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/config"
)

func TestLoadPrecedenceAndRejectSecrets(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("reader: YubiKey YAML\nverbose: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	makeCmd := func(args ...string) *cobra.Command {
		var reader string
		var verbose, jsonOut bool
		cmd := &cobra.Command{Use: "test"}
		cmd.Flags().StringVar(&reader, "reader", "", "")
		cmd.Flags().BoolVar(&verbose, "verbose", false, "")
		cmd.Flags().BoolVar(&jsonOut, "json", false, "")
		if err := cmd.ParseFlags(args); err != nil {
			t.Fatal(err)
		}
		return cmd
	}

	// 1. Config file wins over untouched flag defaults.
	v, used, err := config.Load(makeCmd(), config.Options{
		EnvPrefix:     "TESTAPP",
		ConfigFile:    cfgPath,
		ForbiddenKeys: config.DefaultForbiddenSecretKeys,
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if used != cfgPath || v.GetString("reader") != "YubiKey YAML" || !v.GetBool("verbose") {
		t.Errorf("got (%q, reader=%q, verbose=%v)", used, v.GetString("reader"), v.GetBool("verbose"))
	}

	// 2. Environment variable overrides config file.
	t.Setenv("TESTAPP_READER", "YubiKey ENV")
	v, _, err = config.Load(makeCmd(), config.Options{
		EnvPrefix:     "TESTAPP",
		ConfigFile:    cfgPath,
		ForbiddenKeys: config.DefaultForbiddenSecretKeys,
	})
	if err != nil {
		t.Fatalf("Load env: %v", err)
	}
	if v.GetString("reader") != "YubiKey ENV" {
		t.Errorf("env precedence: reader = %q, want YubiKey ENV", v.GetString("reader"))
	}

	// 3. Explicit CLI flag overrides environment variable and config file.
	v, _, err = config.Load(makeCmd("--reader", "YubiKey FLAG", "--verbose=false"), config.Options{
		EnvPrefix:     "TESTAPP",
		ConfigFile:    cfgPath,
		ForbiddenKeys: config.DefaultForbiddenSecretKeys,
	})
	if err != nil {
		t.Fatalf("Load flag: %v", err)
	}
	if v.GetString("reader") != "YubiKey FLAG" || v.GetBool("verbose") {
		t.Errorf("flag precedence: reader=%q verbose=%v", v.GetString("reader"), v.GetBool("verbose"))
	}

	// 4. Secret keys in config file are rejected!
	secretCfg := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(secretCfg, []byte("reader: YubiKey\npin: \"123456\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err = config.Load(makeCmd(), config.Options{
		ConfigFile:    secretCfg,
		ForbiddenKeys: config.DefaultForbiddenSecretKeys,
	})
	if clierr.ExitCode(err) != clierr.ExitUsage || !strings.Contains(err.Error(), "must not contain secret key") {
		t.Errorf("expected secret rejection UsageError, got %v", err)
	}
}

func TestLoadEmptyEnvPrefixIgnoresOSVars(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("user: yaml-user\nitem:\n  - \"cfg,one\"\n  - cfg2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("USER", "os-user-hijack")
	t.Setenv("ITEM", "hijacked")
	t.Setenv("DEFAULTED", "os-default-hijack")

	cmd := &cobra.Command{Use: "test"}
	cmd.Flags().String("user", "", "")
	cmd.Flags().StringArray("item", nil, "")
	cmd.Flags().String("defaulted", "", "")
	if err := cmd.ParseFlags(nil); err != nil {
		t.Fatal(err)
	}

	v, _, err := config.Load(cmd, config.Options{
		ConfigFile: cfgPath,
		EnvPrefix:  "",
		Defaults:   map[string]any{"defaulted": "from-default"},
	})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := v.GetString("user"); got != "yaml-user" {
		t.Errorf("user = %q, want %q", got, "yaml-user")
	}
	if got, want := v.GetStringSlice("item"), []string{"cfg,one", "cfg2"}; !slices.Equal(got, want) {
		t.Errorf("item = %q, want %q", got, want)
	}
	if got := v.GetString("defaulted"); got != "from-default" {
		t.Errorf("defaulted = %q, want %q", got, "from-default")
	}
}

func TestLoadStringArray(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("item:\n  - \"cfg,one\"\n  - cfg2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	makeCmd := func(args ...string) *cobra.Command {
		var items []string
		cmd := &cobra.Command{Use: "test"}
		cmd.Flags().StringArrayVar(&items, "item", nil, "")
		if err := cmd.ParseFlags(args); err != nil {
			t.Fatal(err)
		}
		return cmd
	}

	// 1. Config file fallback when CLI stringArray flag is untouched, even if
	// an unprefixed ITEM env var is present when EnvPrefix == "".
	t.Setenv("ITEM", "hijacked")
	v, _, err := config.Load(makeCmd(), config.Options{ConfigFile: cfgPath})
	if err != nil {
		t.Fatalf("Load config fallback: %v", err)
	}
	if got, want := v.GetStringSlice("item"), []string{"cfg,one", "cfg2"}; !slices.Equal(got, want) {
		t.Fatalf("config fallback: got %q, want %q", got, want)
	}

	// 2. Prefixed env var overrides config file when EnvPrefix != "".
	t.Setenv("TESTAPP_ITEM", "env1 env2")
	v, _, err = config.Load(makeCmd(), config.Options{
		ConfigFile: cfgPath,
		EnvPrefix:  "TESTAPP",
	})
	if err != nil {
		t.Fatalf("Load env stringArray: %v", err)
	}
	if got, want := v.GetStringSlice("item"), []string{"env1", "env2"}; !slices.Equal(got, want) {
		t.Fatalf("env stringArray precedence: got %q, want %q", got, want)
	}

	// 3. Explicit CLI stringArray flag preserves commas and overrides env and config file.
	v, _, err = config.Load(makeCmd("--item", "a,b", "--item", "c"), config.Options{
		ConfigFile: cfgPath,
		EnvPrefix:  "TESTAPP",
	})
	if err != nil {
		t.Fatalf("Load CLI stringArray: %v", err)
	}
	if got, want := v.GetStringSlice("item"), []string{"a,b", "c"}; !slices.Equal(got, want) {
		t.Fatalf("CLI stringArray precedence: got %q, want %q", got, want)
	}

	// 4. Single empty element round-trips accurately via SliceValue.
	v, _, err = config.Load(makeCmd("--item", ""), config.Options{ConfigFile: cfgPath})
	if err != nil {
		t.Fatalf("Load CLI single empty stringArray: %v", err)
	}
	if got, want := v.GetStringSlice("item"), []string{""}; !slices.Equal(got, want) {
		t.Fatalf("CLI single empty stringArray: got %q, want %q", got, want)
	}
}
