package config_test

import (
	"os"
	"path/filepath"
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
