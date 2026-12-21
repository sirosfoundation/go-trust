package static

import (
	"context"
	"testing"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/sirosfoundation/go-trust/pkg/registry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A policy's whitelist lists replace the action mapping (#309).
func TestWhitelist_PolicyLists(t *testing.T) {
	reg := NewWhitelistRegistry(WithWhitelistConfig(WhitelistConfig{
		Lists: map[string][]string{
			"pid-issuers": {"https://pid.example.com"},
			"eaa-issuers": {"https://eaa.example.com", "https://both.example.com"},
			"pid-both":    {"https://both.example.com"},
		},
		TrustedSubjects: []string{"https://trusted.example.com"},
		Actions:         map[string]string{"credential-issuer": "eaa-issuers"},
	}))
	allowed := func(subject string, lists ...string) bool {
		t.Helper()
		req := &authzen.EvaluationRequest{
			Subject: authzen.Subject{Type: "key", ID: subject},
			Action:  &authzen.Action{Name: "credential-issuer"},
		}
		if lists != nil {
			req.Context = map[string]interface{}{registry.WhitelistListsContextKey: lists}
		}
		resp, err := reg.Evaluate(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		return resp.Decision
	}

	// Without policy lists, as before.
	if allowed("https://pid.example.com") {
		t.Error("the action maps to eaa-issuers")
	}
	if !allowed("https://eaa.example.com") || !allowed("https://trusted.example.com") {
		t.Error("the action mapping and trusted_subjects stopped working")
	}

	// With policy lists, only those lists.
	if !allowed("https://pid.example.com", "pid-issuers") {
		t.Error("a subject on the policy's list was denied")
	}
	if allowed("https://eaa.example.com", "pid-issuers") {
		t.Error("the action mapping applied despite the policy's lists")
	}
	if allowed("https://trusted.example.com", "pid-issuers") {
		t.Error("trusted_subjects counted without being named")
	}
	if !allowed("https://trusted.example.com", "pid-issuers", "trusted_subjects") {
		t.Error("a named trusted_subjects list was not used")
	}
	if allowed("https://pid.example.com", "no-such-list") {
		t.Error("an undefined list matched")
	}

	// A subject on both the policy's list and the action's list is reported
	// as matched through the policy's.
	resp, err := reg.Evaluate(context.Background(), &authzen.EvaluationRequest{
		Subject: authzen.Subject{Type: "key", ID: "https://both.example.com"},
		Action:  &authzen.Action{Name: "credential-issuer"},
		Context: map[string]interface{}{registry.WhitelistListsContextKey: []string{"pid-both"}},
	})
	if err != nil || !resp.Decision {
		t.Fatalf("subject on both lists: %v %+v", err, resp)
	}
	if got := resp.Context.Reason["matched_list"]; got != "pid-both" {
		t.Errorf("matched_list = %v, want pid-both", got)
	}
}

func TestWhitelistConfig_ListNames(t *testing.T) {
	got := WhitelistConfig{
		Lists:           map[string][]string{"a": nil},
		Issuers:         []string{"x"},
		TrustedSubjects: []string{"y"},
	}.ListNames()
	if len(got) != 3 || !got["a"] || !got["issuers"] || !got["trusted_subjects"] || got["verifiers"] {
		t.Fatalf("ListNames = %v", got)
	}
}

// Every list a policy names that the subject is on counts for key binding,
// whatever the list order (#311 review): here the first list grants
// membership only, the second binds the key through a prefix JWKS URL.
func TestWhitelist_PolicyListsBindKeysFromEveryMatchingList(t *testing.T) {
	keys := signerKeys(t)
	srv := statusListServer(t, keys)
	reg := NewWhitelistRegistry(WithWhitelistConfig(WhitelistConfig{
		Lists: map[string][]string{
			"membership": {srv.URL + "/*"},
			"bound":      {srv.URL + "/lists/*"},
		},
		JWKSURIs:  map[string]string{srv.URL + "/lists/*": srv.URL + "/.well-known/jwks.json"},
		AllowHTTP: true,
	}))
	require.NoError(t, reg.Refresh(context.Background()))

	req := statusListSignerReq(srv.URL+"/lists/3f9c", "jwk", keys[0].jwk)
	req.Context = map[string]interface{}{registry.WhitelistListsContextKey: []string{"membership", "bound"}}
	resp, err := reg.Evaluate(context.Background(), req)
	require.NoError(t, err)
	assert.True(t, resp.Decision, "%v", resp.Context.Reason)
	assert.Equal(t, "membership,bound", resp.Context.Reason["matched_list"])

	req.Context = map[string]interface{}{registry.WhitelistListsContextKey: []string{"membership"}}
	resp, err = reg.Evaluate(context.Background(), req)
	require.NoError(t, err)
	assert.False(t, resp.Decision, "a list that does not bind the key does not bind it")
}
