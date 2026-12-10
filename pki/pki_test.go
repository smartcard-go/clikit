package pki_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"testing"

	"github.com/smartcard-go/clikit/pki"
)

func TestParseNameSelfSignedAndVerifyMessage(t *testing.T) {
	name, err := pki.ParseName(`CN=Jane\, Doe,O=Smartcard-Go,C=US`)
	if err != nil {
		t.Fatalf("ParseName: %v", err)
	}
	if name.String() != `CN=Jane\, Doe,O=Smartcard-Go,C=US` {
		t.Errorf("Name = %q", name.String())
	}

	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cert, err := pki.SelfSigned(ecKey, &name, 7)
	if err != nil || cert.Subject.CommonName != "Jane, Doe" {
		t.Fatalf("SelfSigned = %v, %v", cert, err)
	}

	// Verify Ed25519 and ML-DSA with context.
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	msg := []byte("hello clikit")
	if err := pki.VerifyMessage(edPub, crypto.SHA256, msg, ed25519.Sign(edPriv, msg), false, ""); err != nil {
		t.Errorf("VerifyMessage(Ed25519): %v", err)
	}
	dsaKey, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	sig, err := dsaKey.Sign(rand.Reader, msg, &mldsa.Options{Context: "ctx"})
	if err != nil {
		t.Fatal(err)
	}
	if err := pki.VerifyMessage(dsaKey.PublicKey(), 0, msg, sig, false, "ctx"); err != nil {
		t.Errorf("VerifyMessage(ML-DSA): %v", err)
	}
}
