package sheet_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/smartcard-go/clikit/sheet"
)

func TestSheetTrailingEmptyCellDoesNotPanic(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	s := sheet.New(&buf)
	s.Header("#", "reader", "card", "signer")
	s.Row("0", "Alcor Link", "PIV (4.x)", "")
	if err := s.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	got := buf.String()
	want := strings.Join([]string{
		"#  READER      CARD  SIGNER",
		"-  ----------  ----  ------",
		"0  Alcor Link  PIV (4.x)",
		"",
	}, "\n")
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestSheetMixedTrailingEmptyAndFilled(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	s := sheet.New(&buf)
	s.Header("#", "reader", "card", "signer")
	s.Row("0", "Alcor", "no card present in reader slot", "")
	s.Row("1", "YubiKey", "PIV (5.7)", "alice@example.com")
	if err := s.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	got := buf.String()
	want := strings.Join([]string{
		"#  READER   CARD       SIGNER",
		"-  -------  ---------  -----------------",
		"0  Alcor    no card present in reader slot",
		"1  YubiKey  PIV (5.7)  alice@example.com",
		"",
	}, "\n")
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

func TestSheetSingleColumnAndEmptyHeader(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	s := sheet.New(&buf)
	s.Header("name")
	s.Row("piv-gitsign")
	s.Header()
	if err := s.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
}
