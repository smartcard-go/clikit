//go:build windows

package termio

import (
	"os"

	"golang.org/x/term"

	"github.com/smartcard-go/clikit/clierr"
)

func openTerminal() (in, out *os.File, err error) {
	if !term.IsTerminal(int(os.Stdin.Fd())) && !term.IsTerminal(int(os.Stderr.Fd())) {
		return nil, nil, clierr.ErrNoTerminal
	}
	in, err = os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	out, err = os.OpenFile("CONOUT$", os.O_WRONLY, 0)
	if err != nil {
		_ = in.Close()
		return nil, nil, err
	}
	return in, out, nil
}
