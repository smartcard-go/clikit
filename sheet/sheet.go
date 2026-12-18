// Package sheet provides aligned terminal tables (Sheet), hierarchical field
// trees (Node/WriteTree), expiry/retry formatting, and common PIV/X.509 OID
// names shared across smartcard-go CLIs.
package sheet

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// Sheet writes rows of cells in aligned columns grouped into optional sections.
type Sheet struct {
	w      io.Writer
	lines  []sheetLine
	indent string
}

type sheetLine struct {
	indent string
	cells  []string
	rule   bool
	text   string
}

func (l sheetLine) tabular() bool { return l.cells != nil || l.rule }

// New returns a Sheet writing to w.
func New(w io.Writer) *Sheet { return &Sheet{w: w} }

// Section begins a titled section whose rows are indented two spaces.
func (s *Sheet) Section(title string) {
	if len(s.lines) > 0 {
		s.lines = append(s.lines, sheetLine{})
	}
	s.indent = "  "
	s.lines = append(s.lines, sheetLine{text: title})
}

// Header appends uppercased column names followed by a dashed separator.
func (s *Sheet) Header(names ...string) {
	upper := make([]string, len(names))
	for i, n := range names {
		upper[i] = strings.ToUpper(n)
	}
	s.Row(upper...)
	s.lines = append(s.lines, sheetLine{indent: s.indent, rule: true})
}

// Row appends a row of cells.
func (s *Sheet) Row(cells ...string) {
	for len(cells) > 0 && cells[len(cells)-1] == "" {
		cells = cells[:len(cells)-1]
	}
	s.lines = append(s.lines, sheetLine{indent: s.indent, cells: append([]string{}, cells...)})
}

// Flush computes column widths and writes all buffered rows to w.
func (s *Sheet) Flush() error {
	var b strings.Builder
	for i := 0; i < len(s.lines); {
		if !s.lines[i].tabular() {
			b.WriteString(s.lines[i].text + "\n")
			i++
			continue
		}
		j := i
		for j < len(s.lines) && s.lines[j].tabular() {
			j++
		}
		writeTable(&b, s.lines[i:j])
		i = j
	}
	s.lines = nil
	_, err := io.WriteString(s.w, b.String())
	return err
}

func writeTable(b *strings.Builder, lines []sheetLine) {
	var width, widest []int
	grow := func(ws *[]int, k, n int) {
		for len(*ws) <= k {
			*ws = append(*ws, 0)
		}
		(*ws)[k] = max((*ws)[k], n)
	}
	for _, l := range lines {
		for k, c := range l.cells {
			n := utf8.RuneCountInString(c)
			grow(&widest, k, n)
			if k < len(l.cells)-1 {
				grow(&width, k, n)
			}
		}
	}
	write := func(indent string, cells []string) {
		b.WriteString(indent)
		for k, c := range cells {
			b.WriteString(c)
			if k < len(cells)-1 {
				w := 0
				if k < len(width) {
					w = width[k]
				}
				b.WriteString(strings.Repeat(" ", w-utf8.RuneCountInString(c)+2))
			}
		}
		b.WriteString("\n")
	}
	for i, l := range lines {
		if !l.rule {
			write(l.indent, l.cells)
			continue
		}
		cols := 0
		if i > 0 {
			cols = len(lines[i-1].cells)
		}
		dashes := make([]string, cols)
		for k := range dashes {
			n := widest[k]
			if k < cols-1 && k < len(width) {
				n = width[k]
			}
			dashes[k] = strings.Repeat("-", n)
		}
		write(l.indent, dashes)
	}
}

// Node is one line of a hierarchical breakdown: a label, a value, optional
// child nodes, and whether the node is hidden unless verbose output is requested.
type Node struct {
	Label, Value string
	Children     []Node
	Detail       bool
}

// Leaf returns a Node with no children.
func Leaf(label, value string) Node { return Node{Label: label, Value: value} }

// Detailed marks n as verbose-only detail.
func Detailed(n Node) Node {
	n.Detail = true
	return n
}

// Details marks every node in ns as verbose-only detail.
func Details(ns ...Node) []Node {
	for i := range ns {
		ns[i].Detail = true
	}
	return ns
}

// WriteTree renders nodes as a two-column aligned table, omitting detail nodes
// when verbose is false and noting how many lines were hidden.
func WriteTree(w io.Writer, nodes []Node, verbose bool) error {
	s := New(w)
	s.Header("field", "value")
	hidden := 0
	var count func(n Node) int
	count = func(n Node) int {
		c := 1
		for _, child := range n.Children {
			c += count(child)
		}
		return c
	}
	var walk func(ns []Node, depth int)
	walk = func(ns []Node, depth int) {
		for _, n := range ns {
			if n.Detail && !verbose {
				hidden += count(n)
				continue
			}
			s.Row(strings.Repeat("  ", depth)+n.Label, n.Value)
			walk(n.Children, depth+1)
		}
	}
	walk(nodes, 0)
	if err := s.Flush(); err != nil {
		return err
	}
	if hidden > 0 {
		_, err := fmt.Fprintf(w, "\n--verbose shows %d more lines\n", hidden)
		return err
	}
	return nil
}

// HexOf encodes b in uppercase hex, or returns "-" when empty.
func HexOf(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return strings.ToUpper(hex.EncodeToString(b))
}

// IsZero reports whether every byte in b is zero (or b is empty).
func IsZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// DateOf formats t as YYYY-MM-DD, or "-" if zero.
func DateOf(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Format(time.DateOnly)
}

// Tries formats a PIN or biometric verification status.
func Tries(verified, blocked bool, retries *int) string {
	switch {
	case verified:
		return "verified"
	case blocked:
		return "blocked"
	case retries == nil:
		return ""
	case *retries == 1:
		return "1 try left"
	}
	return fmt.Sprintf("%d tries left", *retries)
}

const soon = 30 * 24 * time.Hour

// Expiry formats a date with a warning when expired or within 30 days.
func Expiry(t, now time.Time) string {
	date := t.UTC().Format(time.DateOnly)
	switch s := ExpiresSoon(t, now); {
	case s == "expired":
		return "expired " + date
	case s != "":
		return "expires " + date + ", " + strings.TrimPrefix(s, "expires ")
	}
	return "expires " + date
}

// ExpiresCell formats an expiry column cell with parenthetical warning when near.
func ExpiresCell(t, now time.Time) string {
	date := t.UTC().Format(time.DateOnly)
	if s := ExpiresSoon(t, now); s != "" {
		return date + " (" + strings.TrimPrefix(s, "expires ") + ")"
	}
	return date
}

// ExpiresSoon describes an expired or near-expiring time, or returns "".
func ExpiresSoon(t, now time.Time) string {
	switch left := t.Sub(now); {
	case left < 0:
		return "expired"
	case left < 24*time.Hour:
		return "expires today"
	case left < soon:
		if days := int(left.Hours()/24 + 0.5); days != 1 {
			return fmt.Sprintf("expires in %d days", days)
		}
		return "expires in 1 day"
	}
	return ""
}

// PublicKeyName describes a standard or post-quantum Go public key.
func PublicKeyName(k any) string {
	switch k := k.(type) {
	case *ecdsa.PublicKey:
		return "ECC " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case ed25519.PublicKey:
		return "Ed25519"
	case *ecdh.PublicKey:
		if k.Curve() == ecdh.X25519() {
			return "X25519"
		}
		return fmt.Sprintf("ECDH %v", k.Curve())
	case *mldsa.PublicKey:
		return k.Parameters().String()
	case *mlkem.EncapsulationKey768:
		return "ML-KEM-768"
	case *mlkem.EncapsulationKey1024:
		return "ML-KEM-1024"
	}
	return fmt.Sprintf("%T", k)
}

var oidNames = map[string]string{
	"2.16.840.1.101.3.6.1":  "id-PIV-CHUIDSecurityObject",
	"2.16.840.1.101.3.6.2":  "id-PIV-biometricObject",
	"2.16.840.1.101.3.6.3":  "pivCardholder-Name",
	"2.16.840.1.101.3.6.4":  "pivCardholder-DN",
	"2.16.840.1.101.3.6.5":  "pivSigner-DN",
	"2.16.840.1.101.3.6.6":  "pivFASC-N",
	"2.16.840.1.101.3.6.7":  "id-PIV-content-signing",
	"2.16.840.1.101.3.6.8":  "id-PIV-cardAuth",
	"2.23.136.1.1.1":        "LDS Security Object (ICAO 9303)",
	"1.3.27.1.1.1":          "LDS Security Object (ICAO 9303, the 1.3.27 arc)",
	"2.16.840.1.101.3.8.7":  "id-fpki-pivi-content-signing",
	"1.2.840.113549.1.7.1":  "id-data",
	"1.2.840.113549.1.9.3":  "content type",
	"1.2.840.113549.1.9.4":  "message digest",
	"1.2.840.113549.1.9.5":  "signing time",
	"1.3.6.1.1.16.4":        "entryUUID",
	"1.2.840.113549.1.9.15": "S/MIME capabilities",

	"2.16.840.1.101.3.4.2.1":  "SHA-256",
	"2.16.840.1.101.3.4.2.2":  "SHA-384",
	"2.16.840.1.101.3.4.2.3":  "SHA-512",
	"1.2.840.10045.4.3.2":     "ECDSA with SHA-256",
	"1.2.840.10045.4.3.3":     "ECDSA with SHA-384",
	"1.2.840.10045.4.3.4":     "ECDSA with SHA-512",
	"1.2.840.10045.2.1":       "ECDSA",
	"1.2.840.113549.1.1.1":    "RSA (PKCS #1 v1.5)",
	"1.2.840.113549.1.1.11":   "RSA with SHA-256",
	"1.2.840.113549.1.1.12":   "RSA with SHA-384",
	"1.2.840.113549.1.1.13":   "RSA with SHA-512",
	"1.2.840.113549.1.1.10":   "RSASSA-PSS",
	"1.3.101.110":             "X25519",
	"1.3.101.112":             "Ed25519",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",

	"1.3.6.1.5.5.7.3.2":      "client authentication",
	"1.3.6.1.5.5.7.3.4":      "email protection",
	"1.3.6.1.4.1.311.20.2.2": "smart card logon",
	"1.3.6.1.5.2.3.4":        "PKINIT client authentication",
	"2.5.29.37.0":            "any",
	"1.3.6.1.4.1.311.20.2.3": "user principal name",

	"2.16.840.1.101.3.2.1.3.7":  "id-fpki-common-hardware",
	"2.16.840.1.101.3.2.1.3.13": "id-fpki-common-authentication",
	"2.16.840.1.101.3.2.1.3.17": "id-fpki-common-cardAuth",
	"2.16.840.1.101.3.2.1.3.18": "id-fpki-certpcy-pivi-hardware",
	"2.16.840.1.101.3.2.1.3.19": "id-fpki-certpcy-pivi-cardAuth",
	"2.16.840.1.101.3.2.1.3.20": "id-fpki-certpcy-pivi-contentSigning",
	"2.16.840.1.101.3.2.1.3.39": "id-fpki-common-piv-contentSigning",
}

// ShortOIDName returns oid's human-readable name if known, else its dotted form.
func ShortOIDName(oid asn1.ObjectIdentifier) string {
	if name, ok := oidNames[oid.String()]; ok {
		return name
	}
	return oid.String()
}

// OIDName returns oid's name with its dotted identifier in parentheses, or the
// dotted identifier alone if unknown.
func OIDName(oid asn1.ObjectIdentifier) string {
	if name, ok := oidNames[oid.String()]; ok {
		return fmt.Sprintf("%s (%s)", name, oid)
	}
	return oid.String()
}
