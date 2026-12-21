package config

import (
	"strings"
	"testing"
)

func TestValidate_PolicySelection(t *testing.T) {
	kb := &PolicyConstraintsConfig{RequireKeyBinding: true}
	tests := []struct {
		name     string
		policies map[string]*PolicyConfig
		want     string // "" means valid
	}{
		{name: "action-keyed policies", policies: map[string]*PolicyConfig{
			"credential-issuer": {Constraints: kb}, "credential-verifier": {Constraints: kb},
		}},
		{name: "typed policy and catch-all", policies: map[string]*PolicyConfig{
			"pid-provider":      {Action: "credential-issuer", CredentialTypes: []string{"eu.europa.ec.eudi.pid.1"}, Constraints: kb},
			"credential-issuer": {Constraints: kb},
		}},
		{name: "same type for two actions", policies: map[string]*PolicyConfig{
			"pid-issuer":   {Action: "credential-issuer", CredentialTypes: []string{"pid"}, Constraints: kb},
			"pid-verifier": {Action: "credential-verifier", CredentialTypes: []string{"pid"}, Constraints: kb},
		}},
		{name: "two policies claim a type", policies: map[string]*PolicyConfig{
			"a": {Action: "credential-issuer", CredentialTypes: []string{"pid"}, Constraints: kb},
			"b": {Action: "credential-issuer", CredentialTypes: []string{"mdl", "pid"}, Constraints: kb},
		}, want: `policies "a" and "b" both cover credential type "pid" for action "credential-issuer"`},
		{name: "two catch-alls", policies: map[string]*PolicyConfig{
			"credential-issuer": {Constraints: kb},
			"eaa":               {Action: "credential-issuer", Constraints: kb},
		}, want: `policies "credential-issuer" and "eaa" both answer for action "credential-issuer" without credential_types`},
		{name: "empty type", policies: map[string]*PolicyConfig{
			"a": {Action: "credential-issuer", CredentialTypes: []string{" "}, Constraints: kb},
		}, want: `policy "a": credential_types has an empty entry`},
		{name: "repeated type", policies: map[string]*PolicyConfig{
			"a": {Action: "credential-issuer", CredentialTypes: []string{"pid", "pid"}, Constraints: kb},
		}, want: `policy "a": credential_types lists "pid" twice`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := validBaseConfig()
			c.Policies.Policies = tt.policies
			err := c.Validate()
			switch {
			case tt.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("want an error containing %q, got %v", tt.want, err)
			}
		})
	}
}

func TestValidate_WhitelistActionCoveredByDeclaredAction(t *testing.T) {
	c := validBaseConfig()
	c.Registries.Whitelist = &WhitelistRegistryConfig{
		Enabled: true,
		Actions: map[string]string{"credential-issuer": "pid-issuers"},
	}
	c.Policies.Policies = map[string]*PolicyConfig{
		"pid-provider": {Action: "credential-issuer", CredentialTypes: []string{"pid"}, Constraints: &PolicyConstraintsConfig{RequireKeyBinding: true}},
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("a policy declaring the mapped action was not counted: %v", err)
	}
	// The policy's name is not an action it answers for.
	c.Registries.Whitelist.Actions = map[string]string{"pid-provider": "pid-issuers"}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), `"pid-provider"`) {
		t.Fatalf("want the mapped action pid-provider reported, got %v", err)
	}
}

func TestDeclaredActions(t *testing.T) {
	p := PoliciesConfig{Policies: map[string]*PolicyConfig{
		"credential-verifier": {},
		"pid-provider":        {Action: "credential-issuer"},
		"null":                nil,
	}}
	got := p.DeclaredActions()
	if len(got) != 2 || !got["credential-verifier"] || !got["credential-issuer"] {
		t.Fatalf("DeclaredActions = %v", got)
	}
}

func TestValidate_PolicyScoping(t *testing.T) {
	kb := &PolicyConstraintsConfig{RequireKeyBinding: true}
	for name, tc := range map[string]struct {
		p    *PolicyConfig
		want string
	}{
		"lote types":          {p: &PolicyConfig{Constraints: kb, LoTE: &LoTEPolicyConfig{SchemeTypes: []string{"t"}}}},
		"whitelist lists":     {p: &PolicyConfig{Constraints: kb, Whitelist: &WhitelistPolicyConfig{Lists: []string{"l"}}}},
		"empty lote":          {p: &PolicyConfig{Constraints: kb, LoTE: &LoTEPolicyConfig{}}, want: "lote.scheme_types is empty"},
		"blank lote entry":    {p: &PolicyConfig{Constraints: kb, LoTE: &LoTEPolicyConfig{SchemeTypes: []string{""}}}, want: "lote.scheme_types has an empty entry"},
		"empty whitelist":     {p: &PolicyConfig{Constraints: kb, Whitelist: &WhitelistPolicyConfig{}}, want: "whitelist.lists is empty"},
		"blank whitelist one": {p: &PolicyConfig{Constraints: kb, Whitelist: &WhitelistPolicyConfig{Lists: []string{"l", " "}}}, want: "whitelist.lists has an empty entry"},
	} {
		t.Run(name, func(t *testing.T) {
			c := validBaseConfig()
			c.Policies.Policies = map[string]*PolicyConfig{"credential-issuer": tc.p}
			err := c.Validate()
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}
