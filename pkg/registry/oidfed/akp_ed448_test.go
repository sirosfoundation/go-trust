package oidfed

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	oidfed "github.com/go-oidfed/lib"
	oidfedjwx "github.com/go-oidfed/lib/jwx"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/sirosfoundation/go-cryptoutil/ed448"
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
	ed, _, _ := ed448.GenerateKey(rand.Reader)
	edOther, _, _ := ed448.GenerateKey(rand.Reader)
	edSame, _ := ed448.NewPublicKey(ed.Bytes())
	if !publicKeysEqual(ed, edSame) {
		t.Error("equal Ed448 keys did not match")
	}
	if publicKeysEqual(ed, edOther) || publicKeysEqual(ed, k1.PublicKey()) {
		t.Error("different keys matched")
	}
}

func mldsaCert(t *testing.T, key *mldsa.PrivateKey) *x509.Certificate {
	t.Helper()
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
	return cert
}

// akpSet parses an AKP JWK into a JWKS the way an entity statement's is.
func akpSet(t *testing.T, key *mldsa.PrivateKey) oidfedjwx.JWKS {
	t.Helper()
	raw, _ := json.Marshal(map[string]string{
		"kty": "AKP", "alg": "ML-DSA-65", "kid": "k",
		"pub": base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),
	})
	k, err := jwk.ParseKey(raw)
	if err != nil {
		t.Fatalf("parsing AKP JWK: %v", err)
	}
	set := jwk.NewSet()
	if err := set.AddKey(k); err != nil {
		t.Fatal(err)
	}
	return oidfedjwx.JWKS{Set: set}
}

// The x5c binding check finds an ML-DSA leaf's key in the entity's JWKS, and
// only that key.
func TestVerifyX5CKeyBinding_MLDSA(t *testing.T) {
	key, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	other, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	x5c := []interface{}{base64.StdEncoding.EncodeToString(mldsaCert(t, key).Raw)}
	reg := &OIDFedRegistry{}
	for _, c := range []struct {
		name string
		jwks oidfedjwx.JWKS
		want bool
	}{{"listed key", akpSet(t, key), true}, {"other key", akpSet(t, other), false}} {
		stmt := &oidfed.EntityStatement{EntityStatementPayload: oidfed.EntityStatementPayload{JWKS: c.jwks}}
		got, _, err := reg.verifyX5CKeyBinding(x5c, stmt)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got != c.want {
			t.Errorf("%s: bound = %v, want %v", c.name, got, c.want)
		}
	}
}
