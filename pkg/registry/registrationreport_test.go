package registry

import (
	"context"
	"testing"
	"time"

	"github.com/sirosfoundation/go-trust/pkg/authzen"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The WRPRC evaluation's report is the wallet's registration-policy input:
// every strategy must deliver it at the top level, including the
// aggregating ones (all keeps per-registry results nested; best_match
// drops them).
func TestRegistrationReportSurvivesEveryStrategy(t *testing.T) {
	report := func() *authzen.EvaluationResponse {
		return &authzen.EvaluationResponse{Decision: true, Context: &authzen.EvaluationResponseContext{
			Reason: map[string]interface{}{
				"intended_use_warnings": map[string]interface{}{"requested": "employment", "wrprc": "age-check"},
				"over_request_warnings": map[string]interface{}{"over_requested": []string{"family_name"}},
				"wrprc_status_warning":  "status undetermined",
			},
			TrustMetadata: map[string]interface{}{"wrprc": map[string]interface{}{"intended_use_id": "age-check"}},
		}}
	}
	req := func() *authzen.EvaluationRequest {
		return &authzen.EvaluationRequest{
			Subject:  authzen.Subject{Type: "key", ID: "https://verifier.example"},
			Resource: authzen.Resource{Type: "jwk", ID: "https://verifier.example", Key: []interface{}{map[string]interface{}{"kty": "EC"}}},
		}
	}
	for _, strategy := range []ResolutionStrategy{FirstMatch, AllRegistries, BestMatch, Sequential} {
		t.Run(string(strategy), func(t *testing.T) {
			m := NewRegistryManager(strategy, 5*time.Second)
			// A plain allowing registry first, so the report must be found
			// among the allowing children rather than taken from the first.
			m.Register(&mockRegistry{name: "plain", healthy: true, resourceTypes: []string{"jwk"},
				evaluateResponse: &authzen.EvaluationResponse{Decision: true}})
			m.Register(&mockRegistry{name: "wrprc", healthy: true, resourceTypes: []string{"jwk"}, evaluateResponse: report()})
			if strategy == FirstMatch || strategy == Sequential {
				// These stop at the first allow and return its response
				// whole: put the reporting registry first.
				m = NewRegistryManager(strategy, 5*time.Second)
				m.Register(&mockRegistry{name: "wrprc", healthy: true, resourceTypes: []string{"jwk"}, evaluateResponse: report()})
			}
			resp, err := m.Evaluate(context.Background(), req())
			require.NoError(t, err)
			require.True(t, resp.Decision)
			require.NotNil(t, resp.Context)
			assert.Equal(t, map[string]interface{}{"requested": "employment", "wrprc": "age-check"}, resp.Context.Reason["intended_use_warnings"])
			assert.NotNil(t, resp.Context.Reason["over_request_warnings"])
			assert.Equal(t, "status undetermined", resp.Context.Reason["wrprc_status_warning"])
			md, ok := resp.Context.TrustMetadata.(map[string]interface{})
			require.True(t, ok, "trust_metadata: %#v", resp.Context.TrustMetadata)
			assert.Equal(t, map[string]interface{}{"intended_use_id": "age-check"}, md["wrprc"])
		})
	}
}

func TestMergeRegistrationReport(t *testing.T) {
	warn := func(v string) *authzen.EvaluationResponse {
		return &authzen.EvaluationResponse{Decision: true, Context: &authzen.EvaluationResponseContext{
			Reason: map[string]interface{}{"intended_use_warnings": v},
		}}
	}

	// A denied aggregate carries no report.
	denied := &authzen.EvaluationResponse{Decision: false}
	mergeRegistrationReport(denied, []*authzen.EvaluationResponse{warn("a")})
	assert.Nil(t, denied.Context)

	// A denying child's report is not the allowed decision's.
	resp := &authzen.EvaluationResponse{Decision: true}
	d := warn("from-denial")
	d.Decision = false
	mergeRegistrationReport(resp, []*authzen.EvaluationResponse{d, nil, warn("from-allow")})
	assert.Equal(t, "from-allow", resp.Context.Reason["intended_use_warnings"])

	// The first allowing child's report wins; existing members are kept.
	resp = &authzen.EvaluationResponse{Decision: true, Context: &authzen.EvaluationResponseContext{
		Reason: map[string]interface{}{"registries_matched": []string{"x"}},
	}}
	mergeRegistrationReport(resp, []*authzen.EvaluationResponse{warn("first"), warn("second")})
	assert.Equal(t, "first", resp.Context.Reason["intended_use_warnings"])
	assert.Equal(t, []string{"x"}, resp.Context.Reason["registries_matched"])

	// A non-map trust_metadata is left alone.
	resp = &authzen.EvaluationResponse{Decision: true, Context: &authzen.EvaluationResponseContext{TrustMetadata: "opaque"}}
	mergeRegistrationReport(resp, []*authzen.EvaluationResponse{{Decision: true, Context: &authzen.EvaluationResponseContext{
		TrustMetadata: map[string]interface{}{"wrprc": map[string]interface{}{}},
	}}})
	assert.Equal(t, "opaque", resp.Context.TrustMetadata)
}
