package registry

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"testing"

	"github.com/sirosfoundation/go-cryptoutil/ed448"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// EdDSA (RFC 8037), Ed25519/Ed448 (RFC 9864) and ML-DSA (RFC 9964) JWS
// signatures verify, and a signature never passes under the wrong key type,
// curve or parameter set (#295).
func TestVerifyJWSSignature_EdDSAAndMLDSA(t *testing.T) {
	input := []byte("eyJhbGciOiJ4In0.eyJzdWIiOiJ4In0")

	_, ed25519Priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed25519Pub := ed25519Priv.Public().(ed25519.PublicKey)
	ed25519Sig := ed25519.Sign(ed25519Priv, input)

	ed448Pub, ed448Priv, err := ed448.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ed448Sig, err := ed448Priv.Sign(rand.Reader, input, crypto.Hash(0))
	require.NoError(t, err)

	mldsaKeys := map[string]*mldsa.PrivateKey{}
	for alg, params := range map[string]mldsa.Parameters{
		"ML-DSA-44": mldsa.MLDSA44(), "ML-DSA-65": mldsa.MLDSA65(), "ML-DSA-87": mldsa.MLDSA87(),
	} {
		k, err := mldsa.GenerateKey(params)
		require.NoError(t, err)
		mldsaKeys[alg] = k
	}
	mldsaSig := func(alg string) []byte {
		s, err := mldsaKeys[alg].Sign(rand.Reader, input, &mldsa.Options{})
		require.NoError(t, err)
		return s
	}

	for _, c := range []struct {
		alg string
		pub crypto.PublicKey
		sig []byte
	}{
		{"EdDSA", ed25519Pub, ed25519Sig},
		{"Ed25519", ed25519Pub, ed25519Sig},
		{"EdDSA", ed448Pub, ed448Sig},
		{"Ed448", ed448Pub, ed448Sig},
		{"Ed448", &ed448Pub, ed448Sig},
		{"ML-DSA-44", mldsaKeys["ML-DSA-44"].PublicKey(), mldsaSig("ML-DSA-44")},
		{"ML-DSA-65", mldsaKeys["ML-DSA-65"].PublicKey(), mldsaSig("ML-DSA-65")},
		{"ML-DSA-87", mldsaKeys["ML-DSA-87"].PublicKey(), mldsaSig("ML-DSA-87")},
	} {
		t.Run("valid/"+c.alg, func(t *testing.T) {
			assert.NoError(t, VerifyJWSSignature(c.alg, c.pub, input, c.sig))
			tampered := append([]byte{}, c.sig...)
			tampered[0] ^= 1
			assert.Error(t, VerifyJWSSignature(c.alg, c.pub, input, tampered))
			assert.Error(t, VerifyJWSSignature(c.alg, c.pub, append(input, '.'), c.sig))
		})
	}

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	var nilEd448 *ed448.PublicKey
	for _, c := range []struct {
		name, alg string
		pub       crypto.PublicKey
		sig       []byte
	}{
		{"Ed25519 alg, Ed448 key", "Ed25519", ed448Pub, ed448Sig},
		{"Ed448 alg, Ed25519 key", "Ed448", ed25519Pub, ed25519Sig},
		{"EdDSA alg, ECDSA key", "EdDSA", &ecKey.PublicKey, ed25519Sig},
		{"Ed448 alg, nil Ed448 key", "Ed448", nilEd448, ed448Sig},
		{"ML-DSA-65 alg, ML-DSA-44 key", "ML-DSA-65", mldsaKeys["ML-DSA-44"].PublicKey(), mldsaSig("ML-DSA-44")},
		{"ML-DSA-44 alg, Ed25519 key", "ML-DSA-44", ed25519Pub, ed25519Sig},
		{"lower-case alg", "eddsa", ed25519Pub, ed25519Sig},
	} {
		t.Run("refused/"+c.name, func(t *testing.T) {
			assert.Error(t, VerifyJWSSignature(c.alg, c.pub, input, c.sig))
		})
	}
}

// JWSAlgHash names a hash only for the RSA and ECDSA algorithms; any other
// name returns 0 instead of a guessed SHA-512 (#295).
func TestJWSAlgHash(t *testing.T) {
	for alg, want := range map[string]crypto.Hash{
		"RS256": crypto.SHA256, "PS256": crypto.SHA256, "ES256": crypto.SHA256,
		"RS384": crypto.SHA384, "PS384": crypto.SHA384, "ES384": crypto.SHA384,
		"RS512": crypto.SHA512, "PS512": crypto.SHA512, "ES512": crypto.SHA512,
		"EdDSA": 0, "Ed25519": 0, "ML-DSA-65": 0, "HS512": 0, "none": 0, "": 0, "ES999": 0,
	} {
		assert.Equal(t, want, JWSAlgHash(alg), alg)
	}
}
