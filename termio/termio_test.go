package termio_test

import (
	"bytes"
	"encoding/pem"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/termio"
)

func TestPrompterSecret(t *testing.T) {
	t.Run("env takes precedence without prompting", func(t *testing.T) {
		t.Setenv("TEST_TERMIO_PIN", "123456")
		called := false
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) {
				called = true
				return nil, errors.New("should not prompt")
			},
		}
		got, err := p.Secret("TEST_TERMIO_PIN", "PIN: ")
		if err != nil {
			t.Fatalf("Secret: %v", err)
		}
		if called {
			t.Fatal("AskSecret was called despite env var being set")
		}
		if string(got) != "123456" {
			t.Fatalf("got %q, want %q", got, "123456")
		}
	})

	t.Run("empty env var value still takes precedence", func(t *testing.T) {
		t.Setenv("TEST_TERMIO_EMPTY_PIN", "")
		called := false
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) {
				called = true
				return []byte("prompted"), nil
			},
		}
		got, err := p.Secret("TEST_TERMIO_EMPTY_PIN", "PIN: ")
		if err != nil {
			t.Fatalf("Secret: %v", err)
		}
		if called {
			t.Fatal("AskSecret was called despite empty env var being set")
		}
		if len(got) != 0 {
			t.Fatalf("got %q, want empty", got)
		}
	})

	t.Run("prompt succeeds when env unset", func(t *testing.T) {
		var gotPrompt string
		p := termio.Prompter{
			AskSecret: func(prompt string) ([]byte, error) {
				gotPrompt = prompt
				return []byte("secret-val"), nil
			},
		}
		got, err := p.Secret("TEST_TERMIO_UNSET_PIN", "PIN: ")
		if err != nil {
			t.Fatalf("Secret: %v", err)
		}
		if gotPrompt != "PIN: " {
			t.Errorf("prompt = %q, want %q", gotPrompt, "PIN: ")
		}
		if string(got) != "secret-val" {
			t.Errorf("got %q, want %q", got, "secret-val")
		}
	})

	t.Run("ErrNoTerminal with env", func(t *testing.T) {
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) { return nil, clierr.ErrNoTerminal },
		}
		for _, tc := range []struct {
			prompt string
			want   string
		}{
			{"PIN: ", "PIN: no terminal to ask on; set TEST_TERMIO_UNSET_PIN"},
			{"PIN", "PIN: no terminal to ask on; set TEST_TERMIO_UNSET_PIN"},
		} {
			_, err := p.Secret("TEST_TERMIO_UNSET_PIN", tc.prompt)
			if !errors.Is(err, clierr.ErrNoTerminal) {
				t.Fatalf("prompt %q: errors.Is(ErrNoTerminal) = false for %v", tc.prompt, err)
			}
			if clierr.ExitCode(err) != clierr.ExitAuth {
				t.Fatalf("prompt %q: ExitCode = %d, want ExitAuth", tc.prompt, clierr.ExitCode(err))
			}
			if err.Error() != tc.want {
				t.Errorf("prompt %q: err = %q, want %q", tc.prompt, err.Error(), tc.want)
			}
		}
	})

	t.Run("ErrNoTerminal without env omits set suffix", func(t *testing.T) {
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) { return nil, clierr.ErrNoTerminal },
		}
		_, err := p.Secret("", "PIN: ")
		if !errors.Is(err, clierr.ErrNoTerminal) {
			t.Fatalf("errors.Is(ErrNoTerminal) = false for %v", err)
		}
		if clierr.ExitCode(err) != clierr.ExitAuth {
			t.Fatalf("ExitCode = %d, want ExitAuth", clierr.ExitCode(err))
		}
		if strings.Contains(err.Error(), "set") {
			t.Errorf("unexpected dangling set suffix: %q", err.Error())
		}
		if want := "PIN: no terminal to ask on"; err.Error() != want {
			t.Errorf("err = %q, want %q", err.Error(), want)
		}
	})

	t.Run("other AskSecret error propagates", func(t *testing.T) {
		sentinel := errors.New("tty read failed")
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) { return nil, sentinel },
		}
		_, err := p.Secret("TEST_TERMIO_UNSET_PIN", "PIN: ")
		if !errors.Is(err, sentinel) {
			t.Fatalf("err = %v, want %v", err, sentinel)
		}
	})
}

func TestPrompterNewSecret(t *testing.T) {
	t.Run("env returns directly without prompting", func(t *testing.T) {
		t.Setenv("TEST_TERMIO_NEW_PIN", "654321")
		called := false
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) {
				called = true
				return nil, errors.New("should not prompt")
			},
		}
		got, err := p.NewSecret("TEST_TERMIO_NEW_PIN", "new PIN: ")
		if err != nil {
			t.Fatalf("NewSecret: %v", err)
		}
		if called {
			t.Fatal("AskSecret was called despite env var being set")
		}
		if string(got) != "654321" {
			t.Fatalf("got %q, want %q", got, "654321")
		}
	})

	t.Run("prompt match", func(t *testing.T) {
		var prompts []string
		p := termio.Prompter{
			AskSecret: func(prompt string) ([]byte, error) {
				prompts = append(prompts, prompt)
				return []byte("654321"), nil
			},
		}
		got, err := p.NewSecret("TEST_TERMIO_UNSET_NEW_PIN", "new PIN: ")
		if err != nil {
			t.Fatalf("NewSecret: %v", err)
		}
		if string(got) != "654321" {
			t.Fatalf("got %q, want %q", got, "654321")
		}
		if len(prompts) != 2 || prompts[0] != "new PIN: " || prompts[1] != "again, new PIN: " {
			t.Errorf("prompts = %q, want [new PIN: , again, new PIN: ]", prompts)
		}
	})

	t.Run("prompt mismatch", func(t *testing.T) {
		n := 0
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) {
				n++
				if n == 1 {
					return []byte("111111"), nil
				}
				return []byte("222222"), nil
			},
		}
		_, err := p.NewSecret("TEST_TERMIO_UNSET_NEW_PIN", "new PIN: ")
		if clierr.ExitCode(err) != clierr.ExitUsage {
			t.Fatalf("mismatch err = %v (exit %d), want ExitUsage", err, clierr.ExitCode(err))
		}
		if !strings.Contains(err.Error(), "do not match") {
			t.Errorf("mismatch err = %q", err.Error())
		}
	})

	t.Run("ErrNoTerminal on first prompt preserves env", func(t *testing.T) {
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) { return nil, clierr.ErrNoTerminal },
		}
		_, err := p.NewSecret("TEST_TERMIO_UNSET_NEW_PIN", "new PIN: ")
		if !errors.Is(err, clierr.ErrNoTerminal) {
			t.Fatalf("errors.Is(ErrNoTerminal) = false for %v", err)
		}
		if want := "new PIN: no terminal to ask on; set TEST_TERMIO_UNSET_NEW_PIN"; err.Error() != want {
			t.Errorf("err = %q, want %q", err.Error(), want)
		}
	})

	t.Run("ErrNoTerminal on first prompt with empty env omits set", func(t *testing.T) {
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) { return nil, clierr.ErrNoTerminal },
		}
		_, err := p.NewSecret("", "new PIN: ")
		if !errors.Is(err, clierr.ErrNoTerminal) {
			t.Fatalf("errors.Is(ErrNoTerminal) = false for %v", err)
		}
		if strings.Contains(err.Error(), "set") {
			t.Errorf("unexpected dangling set suffix: %q", err.Error())
		}
		if want := "new PIN: no terminal to ask on"; err.Error() != want {
			t.Errorf("err = %q, want %q", err.Error(), want)
		}
	})

	t.Run("ErrNoTerminal on second prompt preserves env", func(t *testing.T) {
		n := 0
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) {
				n++
				if n == 1 {
					return []byte("654321"), nil
				}
				return nil, clierr.ErrNoTerminal
			},
		}
		_, err := p.NewSecret("TEST_TERMIO_UNSET_NEW_PIN", "new PIN: ")
		if !errors.Is(err, clierr.ErrNoTerminal) {
			t.Fatalf("errors.Is(ErrNoTerminal) = false for %v", err)
		}
		if want := "again, new PIN: no terminal to ask on; set TEST_TERMIO_UNSET_NEW_PIN"; err.Error() != want {
			t.Errorf("err = %q, want %q", err.Error(), want)
		}
	})

	t.Run("ErrNoTerminal on second prompt with empty env omits set", func(t *testing.T) {
		n := 0
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) {
				n++
				if n == 1 {
					return []byte("654321"), nil
				}
				return nil, clierr.ErrNoTerminal
			},
		}
		_, err := p.NewSecret("", "new PIN: ")
		if !errors.Is(err, clierr.ErrNoTerminal) {
			t.Fatalf("errors.Is(ErrNoTerminal) = false for %v", err)
		}
		if strings.Contains(err.Error(), "set") {
			t.Errorf("unexpected dangling set suffix: %q", err.Error())
		}
		if want := "again, new PIN: no terminal to ask on"; err.Error() != want {
			t.Errorf("err = %q, want %q", err.Error(), want)
		}
	})

	t.Run("ErrNoTerminal on second prompt with empty or punctuation-only prompt", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			env    string
			prompt string
			want   string
		}{
			{
				name:   "empty prompt with env",
				env:    "PIV_NEW_PIN",
				prompt: "",
				want:   "again: no terminal to ask on; set PIV_NEW_PIN",
			},
			{
				name:   "empty prompt without env",
				env:    "",
				prompt: "",
				want:   "again: no terminal to ask on",
			},
			{
				name:   "whitespace and colon prompt with env",
				env:    "PIV_NEW_PIN",
				prompt: "   : \t ",
				want:   "again: no terminal to ask on; set PIV_NEW_PIN",
			},
			{
				name:   "whitespace and colon prompt without env",
				env:    "",
				prompt: "   : \t ",
				want:   "again: no terminal to ask on",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var prompts []string
				p := termio.Prompter{
					AskSecret: func(prompt string) ([]byte, error) {
						prompts = append(prompts, prompt)
						if len(prompts) == 1 {
							return []byte("654321"), nil
						}
						return nil, clierr.ErrNoTerminal
					},
				}
				_, err := p.NewSecret(tc.env, tc.prompt)
				if !errors.Is(err, clierr.ErrNoTerminal) {
					t.Fatalf("errors.Is(ErrNoTerminal) = false for %v", err)
				}
				if clierr.ExitCode(err) != clierr.ExitAuth {
					t.Fatalf("ExitCode = %d, want ExitAuth", clierr.ExitCode(err))
				}
				if len(prompts) != 2 || prompts[1] != "again: " {
					t.Errorf("prompts = %q, want second prompt %q", prompts, "again: ")
				}
				if strings.Contains(err.Error(), "again,:") {
					t.Errorf("malformed punctuation in error: %q", err.Error())
				}
				if err.Error() != tc.want {
					t.Errorf("err = %q, want %q", err.Error(), tc.want)
				}
			})
		}
	})
}

func TestPrompterHexKey(t *testing.T) {
	t.Run("valid hex from env", func(t *testing.T) {
		t.Setenv("TEST_TERMIO_HEX", "0102030a0b0c")
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) {
				return nil, errors.New("should not prompt")
			},
		}
		got, err := p.HexKey("TEST_TERMIO_HEX", "admin key")
		if err != nil {
			t.Fatalf("HexKey: %v", err)
		}
		want := []byte{0x01, 0x02, 0x03, 0x0a, 0x0b, 0x0c}
		if !bytes.Equal(got, want) {
			t.Fatalf("got %x, want %x", got, want)
		}
	})

	t.Run("valid hex from prompt", func(t *testing.T) {
		var gotPrompt string
		p := termio.Prompter{
			AskSecret: func(prompt string) ([]byte, error) {
				gotPrompt = prompt
				return []byte("deadBEEF"), nil
			},
		}
		got, err := p.HexKey("TEST_TERMIO_UNSET_HEX", "management key")
		if err != nil {
			t.Fatalf("HexKey: %v", err)
		}
		if gotPrompt != "management key (hex): " {
			t.Errorf("prompt = %q, want %q", gotPrompt, "management key (hex): ")
		}
		if !bytes.Equal(got, []byte{0xde, 0xad, 0xbe, 0xef}) {
			t.Fatalf("got %x, want deadbeef", got)
		}
	})

	t.Run("invalid hex", func(t *testing.T) {
		p := termio.Prompter{
			AskSecret: func(string) ([]byte, error) { return []byte("zzzz"), nil },
		}
		_, err := p.HexKey("TEST_TERMIO_UNSET_HEX", "admin key")
		if err == nil || !strings.Contains(err.Error(), "admin key is not valid hex") {
			t.Fatalf("expected invalid hex error, got %v", err)
		}
	})
}

func TestPrompterConfirm(t *testing.T) {
	t.Run("force skips prompt", func(t *testing.T) {
		called := false
		p := termio.Prompter{
			AskConfirm: func(string) bool {
				called = true
				return false
			},
		}
		if err := p.Confirm(true, "reset card?"); err != nil {
			t.Fatalf("Confirm(force=true): %v", err)
		}
		if called {
			t.Fatal("AskConfirm called when force=true")
		}
	})

	t.Run("confirmed returns nil", func(t *testing.T) {
		var gotQ string
		p := termio.Prompter{
			AskConfirm: func(q string) bool {
				gotQ = q
				return true
			},
		}
		if err := p.Confirm(false, "reset card?"); err != nil {
			t.Fatalf("Confirm(true): %v", err)
		}
		if gotQ != "reset card?" {
			t.Errorf("question = %q, want %q", gotQ, "reset card?")
		}
	})

	t.Run("declined returns UsageError", func(t *testing.T) {
		p := termio.Prompter{
			AskConfirm: func(string) bool { return false },
		}
		err := p.Confirm(false, "reset card?")
		if clierr.ExitCode(err) != clierr.ExitUsage {
			t.Fatalf("Confirm(false) = %v (exit %d), want ExitUsage", err, clierr.ExitCode(err))
		}
		if want := "reset card; pass --force to proceed"; err.Error() != want {
			t.Errorf("err = %q, want %q", err.Error(), want)
		}
	})
}

func TestOutputHelpers(t *testing.T) {
	t.Run("Output to buffer and file", func(t *testing.T) {
		var buf bytes.Buffer
		if err := termio.Output(&buf, "", []byte("hello")); err != nil {
			t.Fatalf("Output buffer: %v", err)
		}
		if buf.String() != "hello" {
			t.Fatalf("buffer = %q, want hello", buf.String())
		}

		outFile := filepath.Join(t.TempDir(), "out.bin")
		if err := termio.Output(&buf, outFile, []byte("secret-data")); err != nil {
			t.Fatalf("Output file: %v", err)
		}
		got, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if string(got) != "secret-data" {
			t.Fatalf("file = %q, want secret-data", got)
		}
		if runtime.GOOS != "windows" {
			info, err := os.Stat(outFile)
			if err != nil {
				t.Fatalf("Stat: %v", err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Errorf("file mode = %04o, want 0600", perm)
			}
		}
	})

	t.Run("OutputBinary refuses terminal but allows pipe or file", func(t *testing.T) {
		isTTY := func(io.Writer) bool { return true }
		notTTY := func(io.Writer) bool { return false }

		var buf bytes.Buffer
		err := termio.OutputBinary(&buf, isTTY, "", []byte{0x00, 0xff})
		if clierr.ExitCode(err) != clierr.ExitUsage {
			t.Fatalf("OutputBinary(TTY) = %v (exit %d), want ExitUsage", err, clierr.ExitCode(err))
		}
		if buf.Len() != 0 {
			t.Fatalf("buffer should remain empty on terminal refusal, got %x", buf.Bytes())
		}

		if err := termio.OutputBinary(&buf, notTTY, "", []byte{0x00, 0xff}); err != nil {
			t.Fatalf("OutputBinary(pipe): %v", err)
		}
		if !bytes.Equal(buf.Bytes(), []byte{0x00, 0xff}) {
			t.Fatalf("buffer = %x, want 00ff", buf.Bytes())
		}

		outFile := filepath.Join(t.TempDir(), "bin.der")
		if err := termio.OutputBinary(&buf, isTTY, outFile, []byte{0x01, 0x02}); err != nil {
			t.Fatalf("OutputBinary(file): %v", err)
		}
		got, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatalf("ReadFile: %v", err)
		}
		if !bytes.Equal(got, []byte{0x01, 0x02}) {
			t.Fatalf("file = %x, want 0102", got)
		}
	})

	t.Run("OutputEncoded PEM vs DER", func(t *testing.T) {
		isTTY := func(io.Writer) bool { return true }
		notTTY := func(io.Writer) bool { return false }
		der := []byte{0x30, 0x03, 0x02, 0x01, 0x05}

		var pemBuf bytes.Buffer
		if err := termio.OutputEncoded(&pemBuf, isTTY, "", false, "TEST BLOCK", der); err != nil {
			t.Fatalf("OutputEncoded(PEM): %v", err)
		}
		blk, rest := pem.Decode(pemBuf.Bytes())
		if blk == nil || len(rest) != 0 || blk.Type != "TEST BLOCK" || !bytes.Equal(blk.Bytes, der) {
			t.Fatalf("unexpected PEM output:\n%s", pemBuf.String())
		}

		var derBuf bytes.Buffer
		if err := termio.OutputEncoded(&derBuf, isTTY, "", true, "TEST BLOCK", der); clierr.ExitCode(err) != clierr.ExitUsage {
			t.Fatalf("OutputEncoded(DER, TTY) = %v, want ExitUsage", err)
		}
		if err := termio.OutputEncoded(&derBuf, notTTY, "", true, "TEST BLOCK", der); err != nil {
			t.Fatalf("OutputEncoded(DER, pipe): %v", err)
		}
		if !bytes.Equal(derBuf.Bytes(), der) {
			t.Fatalf("DER output = %x, want %x", derBuf.Bytes(), der)
		}
	})
}

func TestInput(t *testing.T) {
	inFile := filepath.Join(t.TempDir(), "input.txt")
	if err := os.WriteFile(inFile, []byte("from-file"), 0o600); err != nil {
		t.Fatal(err)
	}

	got, err := termio.Input(strings.NewReader("from-stdin"), "demo cmd", inFile)
	if err != nil || string(got) != "from-file" {
		t.Fatalf("Input(file) = %q, %v", got, err)
	}

	got, err = termio.Input(strings.NewReader("from-dash"), "demo cmd", "-")
	if err != nil || string(got) != "from-dash" {
		t.Fatalf("Input(-) = %q, %v", got, err)
	}

	got, err = termio.Input(strings.NewReader("from-pipe"), "demo cmd", "")
	if err != nil || string(got) != "from-pipe" {
		t.Fatalf("Input(empty non-tty) = %q, %v", got, err)
	}

	if _, err := termio.Input(strings.NewReader(""), "demo cmd", filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("Input(missing file) succeeded, want error")
	}
}
