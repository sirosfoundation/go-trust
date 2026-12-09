// Package registry provides trust registry management.
// This file contains shared JWK utility functions used across registries.
package registry

import cryptoutil "github.com/sirosfoundation/go-cryptoutil"

// JWKsMatch reports whether two JWKs hold the same public key. It supports
// EC, RSA, OKP (Ed25519, Ed448, X25519, X448) and AKP (ML-DSA, RFC 9964) and
// compares the members the RFC 7638 thumbprint covers; other members (kid,
// use, private parts) are ignored. A JWK that lacks one of those members
// matches nothing.
func JWKsMatch(jwk1, jwk2 map[string]interface{}) bool {
	return cryptoutil.JWKsMatch(jwk1, jwk2)
}
