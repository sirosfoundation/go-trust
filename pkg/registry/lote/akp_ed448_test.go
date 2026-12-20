package lote

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// rfc9964JWKs returns the public JWKs of RFC 9964 Appendix A.1.
func rfc9964JWKs(t *testing.T) []map[string]any {
	t.Helper()
	data, err := os.ReadFile("../testdata/rfc9964_akp.json")
	require.NoError(t, err)
	var v []map[string]any
	require.NoError(t, json.Unmarshal(data, &v))
	require.Len(t, v, 3)
	return v
}

func evaluateJWK(t *testing.T, reg *Registry, jwk map[string]any) bool {
	t.Helper()
	resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
		Subject:  authzen.Subject{Type: "key", ID: "https://issuer.example.com"},
		Resource: authzen.Resource{Type: "jwk", ID: "https://issuer.example.com", Key: []interface{}{jwk}},
	})
	require.NoError(t, err)
	return resp.Decision
}

// A LoTE entity whose digital identity is an ML-DSA (AKP) or Ed448 (OKP) JWK
// is found by a request carrying the same key, whatever its kid.
func TestEvaluate_AKPAndEd448JWKMatch(t *testing.T) {
	akp := rfc9964JWKs(t)
	ed448 := map[string]any{"kty": "OKP", "crv": "Ed448", "x": base64.RawURLEncoding.EncodeToString(make([]byte, 57))}

	lote := testLoTE()
	sdi := &lote.TrustedEntitiesList[0].TrustedEntityServices[0].ServiceInformation.ServiceDigitalIdentity
	sdi.PublicKeyValues = []map[string]any{akp[0], ed448}

	reg, err := New(Config{Revocation: revocationOff, Sources: []string{writeLoTE(t, t.TempDir(), "lote.json", lote)}})
	require.NoError(t, err)

	req44 := map[string]any{"kty": "AKP", "alg": akp[0]["alg"], "pub": akp[0]["pub"]}
	assert.True(t, evaluateJWK(t, reg, req44), "listed ML-DSA-44 key")
	assert.True(t, evaluateJWK(t, reg, map[string]any{"kty": "OKP", "crv": "Ed448", "x": ed448["x"], "kid": "x"}), "listed Ed448 key")
	assert.False(t, evaluateJWK(t, reg, akp[1]), "unlisted ML-DSA-65 key")

	relabelled := map[string]any{"kty": "AKP", "alg": "ML-DSA-65", "pub": akp[0]["pub"]}
	assert.False(t, evaluateJWK(t, reg, relabelled), "listed key bytes under another alg")
}
