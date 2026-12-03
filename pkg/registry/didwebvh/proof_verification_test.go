package didwebvh

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"

	"github.com/multiformats/go-multibase"
	"github.com/sirosfoundation/go-cryptoutil/jcs"
)

// multikey encodes an Ed25519 public key the way a did:webvh updateKey
// carries it: the 0xed01 multicodec prefix, multibase base58-btc.
func multikey(t *testing.T, pub ed25519.PublicKey) string {
	t.Helper()
	encoded, err := multibase.Encode(multibase.Base58BTC, append([]byte{0xed, 0x01}, pub...))
	if err != nil {
		t.Fatalf("multibase.Encode: %v", err)
	}
	return encoded
}

func unsignedEntry(updateKey string) *DIDLogEntry {
	return &DIDLogEntry{
		VersionID:   "1-QmdTtSD3ThsLvCVEJnvyjJqWHYPRjQMHjCVrYFjmp4HjDe",
		VersionTime: "2026-12-03T09:00:00Z",
		Parameters: DIDParameters{
			Method:     "did:webvh:1.0",
			SCID:       "QmdTtSD3ThsLvCVEJnvyjJqWHYPRjQMHjCVrYFjmp4HjDe",
			UpdateKeys: []string{updateKey},
		},
		State: DIDDocument{ID: "did:webvh:QmdTtSD3ThsLvCVEJnvyjJqWHYPRjQMHjCVrYFjmp4HjDe:example.com"},
	}
}

// signEntry attaches a real eddsa-jcs-2022 proof to entry, made with signer
// over the entry as it stands, naming named as the verification method.
func signEntry(t *testing.T, r *DIDWebVHRegistry, entry *DIDLogEntry, signer ed25519.PrivateKey, named string) {
	t.Helper()
	unsigned, err := r.entryToMap(entry)
	if err != nil {
		t.Fatalf("entryToMap: %v", err)
	}
	signed, err := jcs.NewSuite().Sign(unsigned, signer, &jcs.SignOptions{
		VerificationMethod: "did:key:" + named + "#" + named,
		ProofPurpose:       "assertionMethod",
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	proof, ok := signed["proof"].(map[string]any)
	if !ok {
		t.Fatalf("signed proof is %T, want map[string]any", signed["proof"])
	}
	entry.Proof = []map[string]any{proof}
}

func signedEntry(t *testing.T) (*DIDWebVHRegistry, *DIDLogEntry, ed25519.PrivateKey, string) {
	t.Helper()
	r, err := NewDIDWebVHRegistry(Config{})
	if err != nil {
		t.Fatalf("NewDIDWebVHRegistry: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	key := multikey(t, pub)
	entry := unsignedEntry(key)
	signEntry(t, r, entry, priv, key)
	return r, entry, priv, key
}

// The happy path, which nothing covered before: a log entry signed with the
// key its own parameters authorize verifies.
func TestVerifyProofAcceptsAnEntryItSigned(t *testing.T) {
	r, entry, _, _ := signedEntry(t)
	if err := r.verifyProof(entry, &entry.Parameters); err != nil {
		t.Fatalf("verifyProof rejected an entry signed with its own updateKey: %v", err)
	}
}

// The point of the signature: changing the entry after signing must break it.
func TestVerifyProofRejectsATamperedEntry(t *testing.T) {
	for name, tamper := range map[string]func(*DIDLogEntry){
		"state id":     func(e *DIDLogEntry) { e.State.ID = "did:webvh:QmEvil:attacker.example" },
		"version time": func(e *DIDLogEntry) { e.VersionTime = "2020-01-01T00:00:00Z" },
		"version id":   func(e *DIDLogEntry) { e.VersionID = "2-QmEvil" },
		"added service": func(e *DIDLogEntry) {
			e.State.Service = []any{map[string]any{"id": "#evil", "serviceEndpoint": "https://attacker.example"}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, entry, _, _ := signedEntry(t)
			tamper(entry)
			if err := r.verifyProof(entry, &entry.Parameters); err == nil {
				t.Fatal("verifyProof accepted an entry altered after it was signed")
			}
		})
	}
}

// A proof made by a key the parameters do not authorize must not verify,
// even though the verificationMethod names one that they do.
func TestVerifyProofRejectsAProofFromAnotherKey(t *testing.T) {
	r, err := NewDIDWebVHRegistry(Config{})
	if err != nil {
		t.Fatalf("NewDIDWebVHRegistry: %v", err)
	}
	authorized, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	_, impostor, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	key := multikey(t, authorized)
	entry := unsignedEntry(key)
	signEntry(t, r, entry, impostor, key)

	if err := r.verifyProof(entry, &entry.Parameters); err == nil {
		t.Fatal("verifyProof accepted a proof made by a key the parameters do not authorize")
	}
}
