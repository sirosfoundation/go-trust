package registry

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
)

// loadRFC9964JWKs reads the public JWKs of RFC 9964 Appendix A.1 (ML-DSA-44,
// -65, -87). Each kid is the key's AKP thumbprint (RFC 9964 section 6).
func loadRFC9964JWKs(t *testing.T) []map[string]interface{} {
	t.Helper()
	data, err := os.ReadFile("testdata/rfc9964_akp.json")
	if err != nil {
		t.Fatal(err)
	}
	var v []map[string]interface{}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func withoutKid(jwk map[string]interface{}) map[string]interface{} {
	out := map[string]interface{}{}
	for k, v := range jwk {
		if k != "kid" {
			out[k] = v
		}
	}
	return out
}

func TestJWKsMatch_AKP(t *testing.T) {
	v := loadRFC9964JWKs(t)
	for i, a := range v {
		for j, b := range v {
			if got := JWKsMatch(a, withoutKid(b)); got != (i == j) {
				t.Errorf("%s vs %s: JWKsMatch = %v", a["alg"], b["alg"], got)
			}
		}
	}
	other := withoutKid(v[0])
	other["alg"] = "ML-DSA-65"
	if JWKsMatch(v[0], other) {
		t.Error("AKP JWKs with different alg matched")
	}
}

func TestJWKsMatch_Ed448(t *testing.T) {
	x := base64.RawURLEncoding.EncodeToString(make([]byte, 57))
	a := map[string]interface{}{"kty": "OKP", "crv": "Ed448", "x": x, "kid": "a"}
	b := map[string]interface{}{"kty": "OKP", "crv": "Ed448", "x": x}
	if !JWKsMatch(a, b) {
		t.Error("same Ed448 key did not match")
	}
	b["crv"] = "X448"
	if JWKsMatch(a, b) {
		t.Error("Ed448 matched X448")
	}
}

// A JWK without its key material is no key at all; two of them must not match.
func TestJWKsMatch_MissingKeyMaterial(t *testing.T) {
	a := map[string]interface{}{"kty": "EC", "crv": "P-256"}
	b := map[string]interface{}{"kty": "EC", "crv": "P-256"}
	if JWKsMatch(a, b) {
		t.Error("EC JWKs without x and y matched")
	}
	if JWKsMatch(map[string]interface{}{"kty": "AKP", "alg": "ML-DSA-44"}, map[string]interface{}{"kty": "AKP", "alg": "ML-DSA-44"}) {
		t.Error("AKP JWKs without pub matched")
	}
}
