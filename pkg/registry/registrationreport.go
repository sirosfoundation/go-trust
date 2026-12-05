package registry

import "github.com/sirosfoundation/go-trust/pkg/authzen"

// registrationReportReasonKeys are the reason members a registry's WRPRC
// evaluation reports for the caller's registration policy (the wallet's
// notify/enforce mode). They are policy input, not diagnostics: an
// aggregating strategy that left them nested in all_results — or dropped
// them with it, as best_match does — would turn a reported mismatch or
// over-request into silence.
var registrationReportReasonKeys = []string{
	"intended_use_warnings",
	"over_request_warnings",
	"wrprc_status_warning",
}

// mergeRegistrationReport lifts the registration report of the allowing
// children to the top level of an aggregated response: each reason member
// from the first allowing child that carries it, and the evaluated WRPRC
// (trust_metadata.wrprc) from the first that carries one. Any allowing
// child's warning surfaces, so aggregation can only add findings, never
// hide them. A denied aggregate carries none: there is nothing to present.
func mergeRegistrationReport(resp *authzen.EvaluationResponse, children []*authzen.EvaluationResponse) {
	if resp == nil || !resp.Decision {
		return
	}
	for _, c := range children {
		if c == nil || !c.Decision || c.Context == nil {
			continue
		}
		for _, key := range registrationReportReasonKeys {
			v, ok := c.Context.Reason[key]
			if !ok {
				continue
			}
			if resp.Context == nil {
				resp.Context = &authzen.EvaluationResponseContext{}
			}
			if resp.Context.Reason == nil {
				resp.Context.Reason = map[string]interface{}{}
			}
			if _, set := resp.Context.Reason[key]; !set {
				resp.Context.Reason[key] = v
			}
		}
		md, _ := c.Context.TrustMetadata.(map[string]interface{})
		wrprc, ok := md["wrprc"]
		if !ok {
			continue
		}
		if resp.Context == nil {
			resp.Context = &authzen.EvaluationResponseContext{}
		}
		top, isMap := resp.Context.TrustMetadata.(map[string]interface{})
		if resp.Context.TrustMetadata != nil && !isMap {
			// A non-map trust_metadata set by another merge is not ours to
			// reshape.
			continue
		}
		if top == nil {
			top = map[string]interface{}{}
			resp.Context.TrustMetadata = top
		}
		if _, set := top["wrprc"]; !set {
			top["wrprc"] = wrprc
		}
	}
}
