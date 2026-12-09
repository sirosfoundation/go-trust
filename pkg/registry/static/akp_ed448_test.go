package static

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	cryptoutil "github.com/sirosfoundation/go-cryptoutil"
	"github.com/sirosfoundation/go-cryptoutil/ed448"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// KeyFingerprint is the RFC 7638 thumbprint of the key's JWK. RFC 8037 A.3
// gives the Ed25519 one; this pins the fingerprints of existing whitelists.
func TestKeyFingerprint_RFC8037Ed25519(t *testing.T) {
	x, err := base64.RawURLEncoding.DecodeString("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo")
	require.NoError(t, err)
	fp, err := KeyFingerprint(ed25519.PublicKey(x))
	require.NoError(t, err)
	assert.Equal(t, "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k", fp)
}

// ML-DSA keys parse from AKP JWKs, and their fingerprint is the RFC 9964
// thumbprint, which the RFC's examples give as the kid.
func TestKeyFingerprint_RFC9964AKP(t *testing.T) {
	data, err := os.ReadFile("../testdata/rfc9964_akp.json")
	require.NoError(t, err)
	var vectors []map[string]interface{}
	require.NoError(t, json.Unmarshal(data, &vectors))
	require.Len(t, vectors, 3)
	for _, jwk := range vectors {
		pub, err := ExtractPublicKeyFromRequest("jwk", []interface{}{jwk})
		require.NoError(t, err, jwk["alg"])
		_, ok := pub.(*mldsa.PublicKey)
		require.True(t, ok, "%s parsed to %T", jwk["alg"], pub)
		fp, err := KeyFingerprint(pub)
		require.NoError(t, err)
		assert.Equal(t, jwk["kid"], fp, jwk["alg"])
	}
}

func TestKeyFingerprint_Ed448(t *testing.T) {
	edPub, _, err := ed448.GenerateKey(rand.Reader)
	require.NoError(t, err)
	jwk, err := edPub.JWK()
	require.NoError(t, err)
	pub, err := ParseJWKPublicKey(jwk)
	require.NoError(t, err)
	assert.True(t, edPub.Equal(pub), "parsed to %T", pub)
	fp, err := KeyFingerprint(pub)
	require.NoError(t, err)
	want, err := cryptoutil.JWKThumbprint(jwk)
	require.NoError(t, err)
	assert.Equal(t, want, fp)

	x := jwk["x"].(string)
	jwk["x"] = x[:len(x)-4]
	_, err = ParseJWKPublicKey(jwk)
	assert.Error(t, err, "short Ed448 key")
}
