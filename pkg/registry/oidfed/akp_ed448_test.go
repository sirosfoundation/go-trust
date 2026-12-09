package oidfed

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"math/big"
	"testing"
	"time"

	cryptoutil "github.com/sirosfoundation/go-cryptoutil"
)

func TestPublicKeysEqual_MLDSAAndEd448(t *testing.T) {
	k1, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	k2, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	same, _ := mldsa.NewPublicKey(mldsa.MLDSA44(), k1.PublicKey().Bytes())
	if !publicKeysEqual(k1.PublicKey(), same) {
		t.Error("equal ML-DSA keys did not match")
	}
	if publicKeysEqual(k1.PublicKey(), k2.PublicKey()) {
		t.Error("different ML-DSA keys matched")
	}
	ed := cryptoutil.Ed448PublicKey(make([]byte, cryptoutil.Ed448PublicKeySize))
	if !publicKeysEqual(ed, cryptoutil.Ed448PublicKey(make([]byte, cryptoutil.Ed448PublicKeySize))) {
		t.Error("equal Ed448 keys did not match")
	}
	if publicKeysEqual(ed, k1.PublicKey()) {
		t.Error("Ed448 key matched an ML-DSA key")
	}
}

// An x5c leaf with an ML-DSA key matches the entity's AKP JWK for it.
func TestCertJWKMatches_MLDSACertificate(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "ml-dsa leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes())
	if !certJWKMatches(cert.PublicKey, map[string]interface{}{"kty": "AKP", "alg": "ML-DSA-65", "pub": pub, "kid": "k"}) {
		t.Error("ML-DSA certificate key did not match its AKP JWK")
	}
	if certJWKMatches(cert.PublicKey, map[string]interface{}{"kty": "AKP", "alg": "ML-DSA-44", "pub": pub}) {
		t.Error("matched an AKP JWK with another alg")
	}
}
