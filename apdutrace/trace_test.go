package apdutrace_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/smartcard-go/clikit/apdutrace"
	"github.com/smartcard-go/iso7816"
)

type stubTx struct {
	resps [][]byte
	i     int
}

func (s *stubTx) Transmit(_ context.Context, _ []byte) ([]byte, error) {
	r := s.resps[s.i]
	s.i++
	return r, nil
}

func TestTracerRedactsCommandAndChainedResponse(t *testing.T) {
	tx := &stubTx{resps: [][]byte{
		{0xAA, 0xBB, 0x61, 0x02},
		{0xCC, 0xDD, 0x90, 0x00},
	}}
	var buf bytes.Buffer
	tr := apdutrace.Wrap(tx, &buf, func(c iso7816.Command) (bool, bool) {
		return c.INS == 0x20, c.INS == 0x20
	})

	if _, err := tr.Transmit(t.Context(), []byte{0x00, 0x20, 0x00, 0x80, 0x02, 0x11, 0x22}); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.Transmit(t.Context(), []byte{0x00, 0xC0, 0x00, 0x00, 0x02}); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, leaked := range []string{"1122", "AABB", "CCDD"} {
		if strings.Contains(got, leaked) {
			t.Errorf("secret %s leaked into APDU trace:\n%s", leaked, got)
		}
	}
	if strings.Count(got, "(2 bytes, secret)") != 3 {
		t.Errorf("expected 3 redacted payloads, got:\n%s", got)
	}
}
