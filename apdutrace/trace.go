// Package apdutrace provides a secret-redacting APDU tracing wrapper around
// [iso7816.Transmitter].
package apdutrace

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"github.com/smartcard-go/iso7816"
)

const insGetResponse byte = 0xC0

// SecretFunc classifies whether an APDU's command data (hideCmd) and/or
// response data (hideResp) may carry secret material and must be redacted.
type SecretFunc func(iso7816.Command) (hideCmd, hideResp bool)

type tracer struct {
	t        iso7816.Transmitter
	w        io.Writer
	classify SecretFunc
	secret   bool
}

// Wrap returns an [iso7816.Transmitter] that logs every transmitted command and
// response to w, redacting command or response payloads classified as secret by
// classify. Response redaction state is preserved across GET RESPONSE (0xC0)
// chains.
func Wrap(t iso7816.Transmitter, w io.Writer, classify SecretFunc) iso7816.Transmitter {
	if w == nil {
		return t
	}
	return &tracer{t: t, w: w, classify: classify}
}

func (tr *tracer) Transmit(ctx context.Context, command []byte) ([]byte, error) {
	if c, err := iso7816.ParseCommand(command); err == nil {
		var hideCmd, hideResp bool
		if tr.classify != nil {
			hideCmd, hideResp = tr.classify(c)
		}
		if c.INS != insGetResponse {
			tr.secret = hideResp
		}
		_, _ = fmt.Fprintf(tr.w, "> %02X %02X %02X %02X%s\n", c.CLA, c.INS, c.P1, c.P2, formatBytes(c.Data, hideCmd))
	}
	ans, err := tr.t.Transmit(ctx, command)
	if err != nil {
		_, _ = fmt.Fprintf(tr.w, "< %v\n", err)
		return ans, err
	}
	if n := len(ans); n >= 2 {
		sw := uint16(ans[n-2])<<8 | uint16(ans[n-1])
		_, _ = fmt.Fprintf(tr.w, "<%s %04X\n", formatBytes(ans[:n-2], tr.secret), sw)
	}
	return ans, nil
}

func formatBytes(b []byte, secret bool) string {
	switch {
	case len(b) == 0:
		return ""
	case secret:
		return fmt.Sprintf(" (%d bytes, secret)", len(b))
	default:
		return " " + strings.ToUpper(hex.EncodeToString(b))
	}
}
