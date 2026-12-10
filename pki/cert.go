package pki

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"time"

	"github.com/smartcard-go/clikit/clierr"
)

type ecdhPublicKey interface {
	ECDH() (*ecdh.PublicKey, error)
}

// ParsePKIXFunc parses a DER SubjectPublicKeyInfo payload. Passing nil defaults
// to [x509.ParsePKIXPublicKey]. Callers supporting additional key types (such
// as ML-KEM) can pass a custom parser.
type ParsePKIXFunc func([]byte) (any, error)

// CertPool reads one or more PEM certificates from path.
func CertPool(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, errors.New(path + " holds no PEM certificates")
	}
	return pool, nil
}

// VerifyOptions builds x509.VerifyOptions from PEM roots and optional intermediates paths.
func VerifyOptions(rootsPath, intermediatesPath string) (x509.VerifyOptions, error) {
	roots, err := CertPool(rootsPath)
	if err != nil {
		return x509.VerifyOptions{}, err
	}
	verify := x509.VerifyOptions{Roots: roots}
	if intermediatesPath != "" {
		if verify.Intermediates, err = CertPool(intermediatesPath); err != nil {
			return x509.VerifyOptions{}, err
		}
	}
	return verify, nil
}

// ReadCertificate reads a PEM or DER X.509 certificate from path.
func ReadCertificate(path string) (*x509.Certificate, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if block, _ := pem.Decode(b); block != nil && block.Type == "CERTIFICATE" {
		b = block.Bytes
	}
	return x509.ParseCertificate(b)
}

// ReadPublicKey reads a PEM PUBLIC KEY or CERTIFICATE from path using parsePKIX
// (or x509.ParsePKIXPublicKey when nil).
func ReadPublicKey(path string, parsePKIX ParsePKIXFunc) (crypto.PublicKey, error) {
	if parsePKIX == nil {
		parsePKIX = x509.ParsePKIXPublicKey
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	switch {
	case block == nil:
		return nil, fmt.Errorf("%s holds no PEM", path)
	case block.Type == "PUBLIC KEY":
		return parsePKIX(block.Bytes)
	case block.Type == "CERTIFICATE":
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		return cert.PublicKey, nil
	}
	return nil, fmt.Errorf("%s holds a %s, not a PUBLIC KEY or CERTIFICATE", path, block.Type)
}

// ReadECDHPublicKey reads an ECDH-capable public key (P-256, P-384, P-521, or
// X25519) from a PEM PUBLIC KEY or CERTIFICATE file.
func ReadECDHPublicKey(path string, parsePKIX ParsePKIXFunc) (*ecdh.PublicKey, error) {
	public, err := ReadPublicKey(path, parsePKIX)
	if err != nil {
		return nil, err
	}
	if k, ok := public.(*ecdh.PublicKey); ok {
		return k, nil
	}
	if k, ok := public.(ecdhPublicKey); ok {
		return k.ECDH()
	}
	return nil, clierr.Usage("%s holds a %T, not an ECDH-capable key", path, public)
}

// SelfSigned creates a self-signed X.509 certificate for signer valid for days.
func SelfSigned(signer crypto.Signer, subject *pkix.Name, days int) (*x509.Certificate, error) {
	limit := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 127), big.NewInt(1))
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	serial.Add(serial, big.NewInt(1))
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      *subject,
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.AddDate(0, 0, days),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// VerifySignature checks sig over a precomputed digest under public using
// ECDSA, RSA PKCS #1 v1.5, or RSA-PSS.
func VerifySignature(public crypto.PublicKey, h crypto.Hash, digest, sig []byte, pss bool) error {
	switch k := public.(type) {
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(k, digest, sig) {
			return errors.New("not by this ECC key")
		}
		return nil
	case *rsa.PublicKey:
		if pss {
			return rsa.VerifyPSS(k, h, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
		}
		return rsa.VerifyPKCS1v15(k, h, digest, sig)
	}
	return fmt.Errorf("a key of type %T", public)
}

// VerifyMessage checks sig over msg under public using ECDSA, RSA (PKCS #1 v1.5
// or PSS), Ed25519, or ML-DSA (with optional context).
func VerifyMessage(public crypto.PublicKey, h crypto.Hash, msg, sig []byte, pss bool, mldsaContext string) error {
	if mldsaContext != "" {
		k, ok := public.(*mldsa.PublicKey)
		if !ok {
			return fmt.Errorf("--context requires an ML-DSA key, got %T", public)
		}
		return mldsa.Verify(k, msg, sig, &mldsa.Options{Context: mldsaContext})
	}
	switch k := public.(type) {
	case ed25519.PublicKey:
		if !ed25519.Verify(k, msg, sig) {
			return errors.New("not by this Ed25519 key")
		}
		return nil
	case *mldsa.PublicKey:
		return mldsa.Verify(k, msg, sig, nil)
	case *ecdsa.PublicKey, *rsa.PublicKey:
		hh := h.New()
		hh.Write(msg)
		return VerifySignature(public, h, hh.Sum(nil), sig, pss)
	}
	return fmt.Errorf("a key of type %T", public)
}
