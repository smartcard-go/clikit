package termio

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/smartcard-go/clikit/clierr"
)

func writeAskpassScript(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestFindAskpassPrecedence(t *testing.T) {
	t.Setenv("DISPLAY", "")
	t.Setenv("WAYLAND_DISPLAY", "")
	t.Setenv("PATH", t.TempDir())

	p1 := writeAskpassScript(t, "explicit", "echo 1")
	p2 := writeAskpassScript(t, "smart", "echo 2")
	p3 := writeAskpassScript(t, "ssh", "echo 3")

	t.Setenv("SMARTCARD_ASKPASS", p2)
	t.Setenv("SSH_ASKPASS", p3)

	if got := FindAskpass(p1); got != p1 {
		t.Fatalf("explicit: got %q, want %q", got, p1)
	}
	if got := FindAskpass(""); got != p2 {
		t.Fatalf("SMARTCARD_ASKPASS: got %q, want %q", got, p2)
	}
	t.Setenv("SMARTCARD_ASKPASS", "")
	if got := FindAskpass(""); got != p3 {
		t.Fatalf("SSH_ASKPASS: got %q, want %q", got, p3)
	}
}

func TestAskpassSecretAndConfirm(t *testing.T) {
	ctx := context.Background()
	okScript := writeAskpassScript(t, "ok", `echo "123456"`)
	got, err := AskpassSecret(ctx, okScript, "PIN:")
	if err != nil || string(got) != "123456" {
		t.Fatalf("got (%q, %v)", got, err)
	}

	cancelScript := writeAskpassScript(t, "cancel", `exit 1`)
	if _, err := AskpassSecret(ctx, cancelScript, "PIN:"); !errors.Is(err, ErrCanceled) {
		t.Fatalf("expected ErrCanceled, got %v", err)
	}

	confirmScript := writeAskpassScript(t, "confirm", `[ "$SSH_ASKPASS_PROMPT" = "confirm" ] && echo "yes"`)
	ok, err := AskpassConfirm(ctx, confirmScript, "Proceed?")
	if err != nil || !ok {
		t.Fatalf("confirm got (%v, %v)", ok, err)
	}

	// SSH_ASKPASS_REQUIRE=force routes DefaultAskSecret directly to askpass.
	t.Setenv("SMARTCARD_ASKPASS", okScript)
	t.Setenv("SSH_ASKPASS_REQUIRE", "force")
	got, err = DefaultAskSecret("PIN:")
	if err != nil || string(got) != "123456" {
		t.Fatalf("force DefaultAskSecret got (%q, %v)", got, err)
	}

	// SSH_ASKPASS_REQUIRE=never disables askpass.
	t.Setenv("SSH_ASKPASS_REQUIRE", "never")
	if _, err := DefaultAskSecret("PIN:"); err != nil && !errors.Is(err, clierr.ErrNoTerminal) {
		t.Fatalf("never DefaultAskSecret unexpected err: %v", err)
	}
}
