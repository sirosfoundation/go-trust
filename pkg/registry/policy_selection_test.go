package registry

import (
	"context"
	"testing"
	"time"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pidDoctype = "eu.europa.ec.eudi.pid.1"
	pidVCT     = "urn:eudi:pid:1"
	mdlDoctype = "org.iso.18013.5.1.mDL"
)

// selectionManager has a PID policy and, with catchAll, a catch-all for
// credential-issuer. Each policy is limited to its own registry, and only the
// PID registry allows, so a decision says which policy judged the request.
func selectionManager(t *testing.T, catchAll bool) *RegistryManager {
	t.Helper()
	mgr := NewRegistryManager(FirstMatch, 5*time.Second)
	mgr.Register(&MockRegistry{name: "pid-anchors", decision: true, types: []string{"*"}})
	mgr.Register(&MockRegistry{name: "eaa-anchors", decision: false, types: []string{"*"}})
	pm := NewPolicyManager()
	require.NoError(t, pm.RegisterPolicy(&Policy{
		Name:            "pid-provider",
		Action:          "credential-issuer",
		CredentialTypes: []string{pidDoctype, pidVCT},
		Registries:      []string{"pid-anchors"},
	}))
	if catchAll {
		require.NoError(t, pm.RegisterPolicy(&Policy{
			Name:       "credential-issuer",
			Registries: []string{"eaa-anchors"},
		}))
	}
	mgr.SetPolicyManager(pm)
	return mgr
}

func issuerReq(params map[string]interface{}) *authzen.EvaluationRequest {
	return &authzen.EvaluationRequest{
		Subject:  authzen.Subject{Type: "key", ID: "https://issuer.example.com"},
		Resource: authzen.Resource{Type: "x5c", ID: "https://issuer.example.com", Key: []interface{}{"cert"}},
		Action:   &authzen.Action{Name: "credential-issuer", Parameters: params},
	}
}

func evaluate(t *testing.T, mgr *RegistryManager, req *authzen.EvaluationRequest) *authzen.EvaluationResponse {
	t.Helper()
	resp, err := mgr.Evaluate(context.Background(), req)
	require.NoError(t, err)
	require.NotNil(t, resp)
	return resp
}

func TestPolicySelection_ByCredentialType(t *testing.T) {
	mgr := selectionManager(t, true)

	for name, params := range map[string]map[string]interface{}{
		"vct in credential_types":     {"credential_types": []interface{}{pidVCT}},
		"doctype in credential_types": {"credential_types": []string{pidDoctype}},
		"single string":               {"credential_types": pidVCT},
		"doc_type":                    {"doc_type": pidDoctype},
		"with an uncovered type":      {"credential_types": []interface{}{"urn:other", pidVCT}},
	} {
		t.Run(name, func(t *testing.T) {
			resp := evaluate(t, mgr, issuerReq(params))
			assert.True(t, resp.Decision, "the PID policy judges a PID request: %v", resp.Context)
		})
	}

	t.Run("doc_type in context", func(t *testing.T) {
		req := issuerReq(nil)
		req.Context = map[string]interface{}{"doc_type": pidDoctype}
		assert.True(t, evaluate(t, mgr, req).Decision)
	})

	for name, params := range map[string]map[string]interface{}{
		"other type":  {"credential_types": []interface{}{mdlDoctype}},
		"no types":    nil,
		"empty list":  {"credential_types": []interface{}{}},
		"empty value": {"credential_types": ""},
	} {
		t.Run("catch-all: "+name, func(t *testing.T) {
			resp := evaluate(t, mgr, issuerReq(params))
			assert.False(t, resp.Decision, "the catch-all judges it")
			assert.Equal(t, "credential-issuer", resp.Context.Reason["policy"], "judged by the catch-all: %v", resp.Context.Reason)
		})
	}
}

func TestPolicySelection_NoCatchAllDenies(t *testing.T) {
	mgr := selectionManager(t, false)

	assert.True(t, evaluate(t, mgr, issuerReq(map[string]interface{}{"credential_types": []interface{}{pidVCT}})).Decision)

	resp := evaluate(t, mgr, issuerReq(map[string]interface{}{"credential_types": []interface{}{mdlDoctype}}))
	assert.False(t, resp.Decision, "a non-PID issuer is not judged against PID anchors")
	assert.Equal(t, "no policy defined for these credential types", resp.Context.Reason["error"])
	assert.Equal(t, "credential-issuer", resp.Context.Reason["action"])
	assert.Equal(t, []string{mdlDoctype}, resp.Context.Reason["credential_types"])

	resp = evaluate(t, mgr, issuerReq(nil))
	assert.False(t, resp.Decision, "a request naming no type never falls into a typed policy")
	assert.Equal(t, "no policy defined for these credential types", resp.Context.Reason["error"])
	assert.NotContains(t, resp.Context.Reason, "credential_types")
}

func TestPolicySelection_Conflict(t *testing.T) {
	mgr := selectionManager(t, true)
	pm := mgr.GetPolicyManager()
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "mdl", Action: "credential-issuer", CredentialTypes: []string{mdlDoctype}, Registries: []string{"pid-anchors"}}))

	resp := evaluate(t, mgr, issuerReq(map[string]interface{}{"credential_types": []interface{}{pidVCT, mdlDoctype}}))
	assert.False(t, resp.Decision)
	assert.Equal(t, "credential types are covered by more than one policy", resp.Context.Reason["error"])

	// Types of the same policy are no conflict.
	assert.True(t, evaluate(t, mgr, issuerReq(map[string]interface{}{"credential_types": []interface{}{pidVCT, pidDoctype}})).Decision)
}

func TestPolicySelection_UnreadableTypes(t *testing.T) {
	bad := map[string]map[string]interface{}{
		"number":            {"credential_types": 7},
		"non-string member": {"credential_types": []interface{}{pidVCT, 7}},
		"map":               {"doc_type": map[string]interface{}{"a": "b"}},
		// VICAL checks doc_type only as a string, so a list must not select
		// a policy the registry then does not check against (#310 review).
		"doc_type list": {"doc_type": []interface{}{pidDoctype}},
	}
	t.Run("denied where typed policies choose", func(t *testing.T) {
		mgr := selectionManager(t, true)
		for name, params := range bad {
			resp := evaluate(t, mgr, issuerReq(params))
			assert.False(t, resp.Decision, name)
			assert.Contains(t, resp.Context.Reason["error"], "credential_types could not be read", name)
		}
		many := make([]interface{}, maxRequestCredentialTypes+1)
		for i := range many {
			many[i] = string(rune('a'+i%26)) + string(rune('A'+i/26))
		}
		resp := evaluate(t, mgr, issuerReq(map[string]interface{}{"credential_types": many}))
		assert.Contains(t, resp.Context.Reason["error"], "credential_types could not be read")
	})
	t.Run("ignored for an action without typed policies, as before", func(t *testing.T) {
		mgr := NewRegistryManager(FirstMatch, 5*time.Second)
		mgr.Register(&MockRegistry{name: "reg", decision: true, types: []string{"*"}})
		pm := NewPolicyManager()
		require.NoError(t, pm.RegisterPolicy(&Policy{Name: "credential-issuer"}))
		mgr.SetPolicyManager(pm)
		for name, params := range bad {
			assert.True(t, evaluate(t, mgr, issuerReq(params)).Decision, name)
		}
	})
}

func TestPolicySelection_ActionKeyedPoliciesUnchanged(t *testing.T) {
	// A config written before action and credential_types: policies keyed by
	// action name, a default policy, fail-closed on unknown actions.
	mgr := NewRegistryManager(FirstMatch, 5*time.Second)
	mgr.Register(&MockRegistry{name: "issuers", decision: true, types: []string{"*"}})
	mgr.Register(&MockRegistry{name: "verifiers", decision: false, types: []string{"*"}})
	pm := NewPolicyManager()
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "credential-issuer", Registries: []string{"issuers"}}))
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "mdl-issuer", Registries: []string{"issuers"}}))
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "credential-verifier", Registries: []string{"verifiers"}}))
	def := &Policy{Name: "default", Registries: []string{"issuers"}}
	require.NoError(t, pm.RegisterPolicy(def))
	require.NoError(t, pm.SetDefaultPolicy(def), "re-registering the default under its own name")
	mgr.SetPolicyManager(pm)

	withTypes := map[string]interface{}{"credential_types": []interface{}{pidVCT}, "doc_type": mdlDoctype}
	for _, params := range []map[string]interface{}{nil, withTypes, {"credential_types": 7}} {
		assert.True(t, evaluate(t, mgr, issuerReq(params)).Decision)
		req := issuerReq(params)
		req.Action.Name = "mdl-issuer"
		assert.True(t, evaluate(t, mgr, req).Decision)
		req = issuerReq(params)
		req.Action.Name = "credential-verifier"
		assert.False(t, evaluate(t, mgr, req).Decision)
		req = issuerReq(params)
		req.Action.Name = "pid-provider"
		resp := evaluate(t, mgr, req)
		assert.Equal(t, "no policy defined for action", resp.Context.Reason["error"])
		req = issuerReq(params)
		req.Action = nil
		assert.True(t, evaluate(t, mgr, req).Decision, "no action: default policy")
	}
}

func TestPolicyManager_DeclaredActions(t *testing.T) {
	pm := NewPolicyManager()
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "pid-provider", Action: "credential-issuer", CredentialTypes: []string{pidVCT}}))
	assert.False(t, pm.IsUnknownAction("credential-issuer"), "a policy named for its class answers for its action")
	assert.True(t, pm.IsUnknownAction("pid-provider"), "the policy's name is not an action it answers for")
	assert.Equal(t, []string{"credential-issuer"}, pm.DeclaredActions())
	assert.Equal(t, "credential-issuer", (&Policy{Name: "pid-provider", Action: "credential-issuer"}).ActionName())
	assert.Equal(t, "credential-issuer", (&Policy{Name: "credential-issuer"}).ActionName())
}

func TestPolicyManager_RegisterRejectsAmbiguity(t *testing.T) {
	pm := NewPolicyManager()
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "pid", Action: "credential-issuer", CredentialTypes: []string{pidVCT}}))
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "credential-issuer"}))

	err := pm.RegisterPolicy(&Policy{Name: "pid2", Action: "credential-issuer", CredentialTypes: []string{"x", pidVCT}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), pidVCT)
	err = pm.RegisterPolicy(&Policy{Name: "other", Action: "credential-issuer"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "without credential_types")
	assert.ErrorContains(t, pm.RegisterPolicy(&Policy{Name: "e", Action: "a", CredentialTypes: []string{""}}), "empty")
	assert.ErrorContains(t, pm.RegisterPolicy(&Policy{Name: "d", Action: "a", CredentialTypes: []string{"x", "x"}}), "twice")
	// A rejected policy leaves nothing behind.
	assert.True(t, pm.IsUnknownAction("a"))
	_, res := pm.ResolvePolicy("credential-issuer", []string{"x"})
	assert.Equal(t, PolicyMatched, res)

	// The same type for another action is no conflict.
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "pid-verify", Action: "credential-verifier", CredentialTypes: []string{pidVCT}}))

	// Re-registering a policy replaces it, including its types.
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "pid", Action: "credential-issuer", CredentialTypes: []string{pidDoctype}}))
	p, _ := pm.ResolvePolicy("credential-issuer", []string{pidVCT})
	assert.Equal(t, "credential-issuer", p.Name, "the replaced type no longer selects it")
	p, _ = pm.ResolvePolicy("credential-issuer", []string{pidDoctype})
	assert.Equal(t, "pid", p.Name)

	// Re-registering the same *Policy after changing its Action drops it from
	// the action it was indexed under (#310 review).
	moved := &Policy{Name: "moving", Action: "act-one"}
	require.NoError(t, pm.RegisterPolicy(moved))
	moved.Action = "act-two"
	require.NoError(t, pm.RegisterPolicy(moved))
	assert.True(t, pm.IsUnknownAction("act-one"), "the old action still matches the moved policy")
	assert.False(t, pm.IsUnknownAction("act-two"))

	// Moving a policy to another action drops it from the old one.
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "pid", Action: "pid-only", CredentialTypes: []string{pidDoctype}}))
	p, _ = pm.ResolvePolicy("credential-issuer", []string{pidDoctype})
	assert.Equal(t, "credential-issuer", p.Name)
	pm.unindex("pid")
	assert.True(t, pm.IsUnknownAction("pid-only"), "an action left with no policies is unknown again")
}

func TestRequestCredentialTypes(t *testing.T) {
	req := issuerReq(map[string]interface{}{"credential_types": []interface{}{"a", "b", "a", ""}, "doc_type": "c"})
	req.Context = map[string]interface{}{"credential_types": []string{"b", "d"}}
	got, err := RequestCredentialTypes(req)
	require.NoError(t, err)
	assert.Equal(t, []string{"a", "b", "c", "d"}, got)

	got, err = RequestCredentialTypes(&authzen.EvaluationRequest{})
	require.NoError(t, err)
	assert.Empty(t, got)

	_, err = RequestCredentialTypes(&authzen.EvaluationRequest{Context: map[string]interface{}{"doc_type": []string{"x"}}})
	assert.ErrorContains(t, err, "context.doc_type must be a string")
}

// Registries judge the credential types that chose the policy (#310 review):
// a PID policy selected by doc_type must still apply what the registries
// derive from credential_types.
func TestPolicySelection_RegistriesSeeTheSelectingTypes(t *testing.T) {
	var captured map[string]interface{}
	mgr := newCapturingManager(t, &captured)
	pm := NewPolicyManager()
	require.NoError(t, pm.RegisterPolicy(&Policy{
		Name: "pid-provider", Action: "credential-issuer", CredentialTypes: []string{pidDoctype, pidVCT},
		OIDFed: &OIDFedPolicyConstraints{CredentialTypeTrustMarks: map[string][]string{pidDoctype: {"https://tm.example/pid"}}},
	}))
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "credential-issuer"}))
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "credential-verifier"}))
	mgr.SetPolicyManager(pm)

	run := func(action string, params, ctx map[string]interface{}) map[string]interface{} {
		t.Helper()
		req := x5cRequest(ctx)
		req.Action = &authzen.Action{Name: action, Parameters: params}
		_, err := mgr.Evaluate(context.Background(), req)
		require.NoError(t, err)
		return captured
	}

	got := run("credential-issuer", map[string]interface{}{"doc_type": pidDoctype}, nil)
	assert.Equal(t, []string{pidDoctype}, got["credential_types"], "doc_type reaches registries as a credential type")
	assert.Equal(t, "pid-provider", got["_policy"])
	assert.NotNil(t, got["credential_type_trust_marks"])

	got = run("credential-issuer", map[string]interface{}{"credential_types": pidVCT}, map[string]interface{}{"credential_types": []interface{}{pidDoctype}})
	assert.Equal(t, []string{pidVCT, pidDoctype}, got["credential_types"], "scalar and context types are merged")

	got = run("credential-issuer", map[string]interface{}{"credential_types": []interface{}{}}, nil)
	assert.NotContains(t, got, "credential_types")

	// An action without typed policies keeps the client's value as sent.
	got = run("credential-verifier", map[string]interface{}{"credential_types": pidVCT, "doc_type": pidDoctype}, nil)
	assert.Equal(t, pidVCT, got["credential_types"])
}

// The types that chose a typed policy reach registries in a server-controlled
// key; the catch-all sets none, and a client cannot set it.
func TestPolicySelection_SelectedTypesReachRegistries(t *testing.T) {
	var captured map[string]interface{}
	mgr := newCapturingManager(t, &captured)
	pm := NewPolicyManager()
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "pid-provider", Action: "credential-issuer", CredentialTypes: []string{pidDoctype, pidVCT}}))
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "credential-issuer"}))
	mgr.SetPolicyManager(pm)

	forged := map[string]interface{}{SelectedCredentialTypesContextKey: []string{mdlDoctype}}
	req := x5cRequest(forged)
	req.Action = &authzen.Action{Name: "credential-issuer", Parameters: map[string]interface{}{
		"credential_types": []interface{}{"urn:other", pidDoctype},
	}}
	_, err := mgr.Evaluate(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, []string{pidDoctype}, captured[SelectedCredentialTypesContextKey], "only the types the policy covers")

	req = x5cRequest(forged)
	req.Action = &authzen.Action{Name: "credential-issuer", Parameters: map[string]interface{}{"credential_types": []interface{}{"urn:other"}}}
	_, err = mgr.Evaluate(context.Background(), req)
	require.NoError(t, err)
	assert.NotContains(t, captured, SelectedCredentialTypesContextKey, "the catch-all is chosen by no type")
}

// The selected policy's LoTE and whitelist scoping reaches registries through
// server-controlled context keys, which a client cannot set itself.
func TestPolicyScoping_ReachesRegistries(t *testing.T) {
	var captured map[string]interface{}
	mgr := newCapturingManager(t, &captured)
	pm := NewPolicyManager()
	require.NoError(t, pm.RegisterPolicy(&Policy{
		Name: "pid-provider", Action: "credential-issuer", CredentialTypes: []string{pidVCT},
		LoTE:      &LoTEPolicyConstraints{SchemeTypes: []string{"pid-list-type"}},
		Whitelist: &WhitelistPolicyConstraints{Lists: []string{"pid-issuers"}},
	}))
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "credential-issuer"}))
	mgr.SetPolicyManager(pm)

	forged := map[string]interface{}{
		LoTESchemeTypesContextKey: []string{"forged"},
		WhitelistListsContextKey:  []string{"forged"},
	}
	req := x5cRequest(forged)
	req.Action = &authzen.Action{Name: "credential-issuer", Parameters: map[string]interface{}{
		"credential_types":        []interface{}{pidVCT},
		LoTESchemeTypesContextKey: []string{"forged"},
	}}
	_, err := mgr.Evaluate(context.Background(), req)
	require.NoError(t, err)
	assert.Equal(t, []string{"pid-list-type"}, captured[LoTESchemeTypesContextKey])
	assert.Equal(t, []string{"pid-issuers"}, captured[WhitelistListsContextKey])

	// The catch-all sets no scoping, and forged keys do not survive.
	req = x5cRequest(forged)
	req.Action = &authzen.Action{Name: "credential-issuer"}
	_, err = mgr.Evaluate(context.Background(), req)
	require.NoError(t, err)
	assert.NotContains(t, captured, LoTESchemeTypesContextKey)
	assert.NotContains(t, captured, WhitelistListsContextKey)
	assert.Nil(t, PolicyStrings(&authzen.EvaluationRequest{Context: captured}, LoTESchemeTypesContextKey))
}

// RegisterPolicy refuses scoping blocks that would scope nothing, so a
// programmatically installed policy cannot fall back to unscoped trust
// (#311 review).
func TestPolicyManager_RegisterRejectsEmptyScoping(t *testing.T) {
	pm := NewPolicyManager()
	for name, p := range map[string]*Policy{
		"empty lote":      {Name: "a", LoTE: &LoTEPolicyConstraints{}},
		"blank lote":      {Name: "b", LoTE: &LoTEPolicyConstraints{SchemeTypes: []string{" "}}},
		"empty whitelist": {Name: "c", Whitelist: &WhitelistPolicyConstraints{}},
		"blank whitelist": {Name: "d", Whitelist: &WhitelistPolicyConstraints{Lists: []string{"l", ""}}},
	} {
		assert.Error(t, pm.RegisterPolicy(p), name)
		assert.True(t, pm.IsUnknownAction(p.Name), "%s: a rejected policy was registered", name)
	}
	require.NoError(t, pm.RegisterPolicy(&Policy{Name: "e",
		LoTE: &LoTEPolicyConstraints{SchemeTypes: []string{"t"}}, Whitelist: &WhitelistPolicyConstraints{Lists: []string{"l"}}}))
}
