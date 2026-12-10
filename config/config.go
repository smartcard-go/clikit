// Package config integrates a non-global [viper.Viper] instance with [cobra.Command]
// for non-secret CLI configuration files (YAML, TOML, JSON), environment
// variables, and explicit CLI flags.
//
// Precedence is strictly: explicit CLI flags > environment variables > config
// file > defaults. Secrets (such as PINs, PUKs, and private/management keys)
// should never be stored in config files; use [RejectKeys] to enforce this.
package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"

	"github.com/smartcard-go/clikit/clierr"
)

// Options configures a non-global Viper configuration load.
type Options struct {
	// AppName is the directory name under $XDG_CONFIG_HOME / ~/.config
	// (e.g. "yubikey" -> ~/.config/yubikey/config.yaml).
	AppName string
	// EnvPrefix is the environment variable prefix (e.g. "YUBIKEY").
	EnvPrefix string
	// ConfigFile overrides automatic config discovery when non-empty.
	ConfigFile string
	// Defaults sets fallback values before config file, env, and flags.
	Defaults map[string]any
	// ForbiddenKeys lists config-file keys (such as "pin", "puk", "admin_key")
	// that must be rejected if present in a config file so secrets are never
	// persisted in plaintext configuration.
	ForbiddenKeys []string
}

// DefaultForbiddenSecretKeys is the standard set of secret key names that
// smartcard-go CLIs refuse to read from on-disk configuration files.
var DefaultForbiddenSecretKeys = []string{
	"pin", "puk", "admin_key", "admin-key", "management_key", "management-key",
	"piv_pin", "piv_puk", "piv_admin_key", "private_key", "private-key",
}

// Load creates a fresh *viper.Viper, loads defaults, optional config file,
// environment variables, and binds explicitly changed flags from cmd.
// Returns the populated Viper instance and the resolved config file path (empty
// if no config file was loaded).
func Load(cmd *cobra.Command, opts Options) (*viper.Viper, string, error) {
	v := viper.New()
	for k, val := range opts.Defaults {
		v.SetDefault(k, val)
	}

	if opts.EnvPrefix != "" {
		v.SetEnvPrefix(opts.EnvPrefix)
		v.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))
		v.AutomaticEnv()
	}

	var usedFile string
	if opts.ConfigFile != "" {
		v.SetConfigFile(opts.ConfigFile)
		if err := v.ReadInConfig(); err != nil {
			return nil, "", clierr.Usage("config %s: %v", opts.ConfigFile, err)
		}
		usedFile = v.ConfigFileUsed()
	} else if opts.AppName != "" {
		v.SetConfigName("config")
		for _, dir := range defaultConfigDirs(opts.AppName) {
			v.AddConfigPath(dir)
		}
		if err := v.ReadInConfig(); err != nil {
			if _, notFound := errors.AsType[viper.ConfigFileNotFoundError](err); !notFound {
				return nil, "", clierr.Usage("config: %v", err)
			}
		} else {
			usedFile = v.ConfigFileUsed()
		}
	}

	if usedFile != "" && len(opts.ForbiddenKeys) > 0 {
		if err := RejectKeys(v, opts.ForbiddenKeys...); err != nil {
			return nil, usedFile, err
		}
	}

	if cmd != nil {
		// Bind untouched flags only when EnvPrefix is set so Viper knows
		// flag keys for AutomaticEnv without leaking unprefixed OS env vars
		// or overwriting config-file values with flag defaults. Explicitly
		// passed CLI flags always take highest precedence.
		bindEnv := opts.EnvPrefix != ""
		bindFlags(v, cmd.InheritedFlags(), bindEnv)
		bindFlags(v, cmd.Flags(), bindEnv)
	}

	return v, usedFile, nil
}

func bindFlags(v *viper.Viper, fs *pflag.FlagSet, bindEnv bool) {
	if fs == nil {
		return
	}
	fs.VisitAll(func(f *pflag.Flag) {
		key := f.Name
		if f.Changed {
			// Explicitly passed on command line: highest precedence.
			switch f.Value.Type() {
			case "bool":
				if b, err := fs.GetBool(f.Name); err == nil {
					v.Set(key, b)
					return
				}
			case "int":
				if n, err := fs.GetInt(f.Name); err == nil {
					v.Set(key, n)
					return
				}
			case "stringSlice":
				if ss, err := fs.GetStringSlice(f.Name); err == nil {
					v.Set(key, ss)
					return
				}
			case "stringArray":
				if sv, ok := f.Value.(pflag.SliceValue); ok {
					v.Set(key, slices.Clone(sv.GetSlice()))
					return
				}
				if sa, err := fs.GetStringArray(f.Name); err == nil {
					v.Set(key, sa)
					return
				}
			}
			v.Set(key, f.Value.String())
		} else if bindEnv {
			// Register key with Viper so AutomaticEnv recognizes it without
			// overwriting config-file values with flag defaults.
			_ = v.BindEnv(key)
		}
	})
}

// RejectKeys returns a UsageError if any forbidden key is set in v's config file.
func RejectKeys(v *viper.Viper, keys ...string) error {
	for _, k := range keys {
		if v.InConfig(k) {
			return clierr.Usage("config file %s must not contain secret key %q; pass secrets via environment variable or terminal prompt", v.ConfigFileUsed(), k)
		}
	}
	return nil
}

func defaultConfigDirs(appName string) []string {
	var dirs []string
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		dirs = append(dirs, filepath.Join(xdg, appName))
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		dirs = append(dirs, filepath.Join(home, ".config", appName))
	}
	if cfgDir, err := os.UserConfigDir(); err == nil && cfgDir != "" {
		p := filepath.Join(cfgDir, appName)
		if len(dirs) == 0 || dirs[len(dirs)-1] != p {
			dirs = append(dirs, p)
		}
	}
	return dirs
}

// NormalizeCobraError converts common Cobra/pflag syntax errors into UsageError.
func NormalizeCobraError(root *cobra.Command, err error) error {
	if err == nil || clierr.ExitCode(err) == clierr.ExitUsage {
		return err
	}
	msg := err.Error()
	if strings.HasPrefix(msg, "required flag(s) ") {
		return clierr.Usage("%s", msg)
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
			return clierr.Usage("%s; see %s --help", msg, root.Name())
		}
	}
	return fmt.Errorf("%w", err)
}
