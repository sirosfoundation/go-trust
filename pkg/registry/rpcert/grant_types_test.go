package rpcert

import (
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	pidVCT   = "urn:eudi:pid:1"
	otherVCT = "urn:example:other:1"
)

func TestCredentialTypes(t *testing.T) {
	const doctype = "eu.europa.ec.eudi.pid.1"
	assert.Equal(t, []string{pidVCT, otherVCT},
		CredentialTypes("dc+sd-jwt", map[string]interface{}{"vct_values": []interface{}{pidVCT, 7, otherVCT}}))
	assert.Equal(t, []string{pidVCT}, CredentialTypes("vc+sd-jwt", map[string]interface{}{"vct_values": []string{pidVCT, ""}}))
	assert.Equal(t, []string{doctype}, CredentialTypes("mso_mdoc", map[string]interface{}{"doctype_value": doctype}))
	assert.Empty(t, CredentialTypes("dc+sd-jwt", nil))
	assert.Empty(t, CredentialTypes("dc+sd-jwt", map[string]interface{}{"type_values": []interface{}{"x"}}))

	// A member of another format names no type.
	assert.Empty(t, CredentialTypes("dc+sd-jwt", map[string]interface{}{"doctype_value": pidVCT}))
	assert.Empty(t, CredentialTypes("mso_mdoc", map[string]interface{}{"vct_values": []interface{}{doctype}}))
	// An unknown format reads both.
	assert.Equal(t, []string{pidVCT, doctype},
		CredentialTypes("", map[string]interface{}{"vct_values": []interface{}{pidVCT}, "doctype_value": doctype}))
}

func TestDetectOverRequestPaths_ScopedByCredentialType(t *testing.T) {
	grantPID := ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"age_equal_or_over", "18"}, Types: []string{pidVCT}}
	path := []string{"age_equal_or_over", "18"}
	cases := []struct {
		name    string
		grants  []ClaimPathGrant
		req     ClaimPathGrant
		granted bool
	}{
		{"the granted type", []ClaimPathGrant{grantPID}, ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{pidVCT}}, true},
		{"another type", []ClaimPathGrant{grantPID}, ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{otherVCT}}, false},
		{"the granted type and another", []ClaimPathGrant{grantPID}, ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{pidVCT, otherVCT}}, false},
		{"a DCQL query naming no type", []ClaimPathGrant{grantPID}, ClaimPathGrant{Format: "dc+sd-jwt", Path: path}, false},
		{"a flat requested attribute", []ClaimPathGrant{grantPID}, ClaimPathGrant{Path: path, Flat: true}, true},
		{"a DCQL query without a format", []ClaimPathGrant{grantPID}, ClaimPathGrant{Path: path, Types: []string{pidVCT}}, false},
		{"a DCQL query without a format, untyped grant", []ClaimPathGrant{{Path: path}}, ClaimPathGrant{Path: path}, false},
		{"an untyped grant covers any type", []ClaimPathGrant{{Format: "dc+sd-jwt", Path: path}}, ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{otherVCT}}, true},
		{
			"types covered by two grants together",
			[]ClaimPathGrant{grantPID, {Format: "dc+sd-jwt", Path: path, Types: []string{otherVCT}}},
			ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{pidVCT, otherVCT}},
			true,
		},
		{
			"a type granted for another path only",
			[]ClaimPathGrant{grantPID, {Format: "dc+sd-jwt", Path: []string{"given_name"}, Types: []string{otherVCT}}},
			ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{otherVCT}},
			false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := DetectOverRequestPaths(&RPEntitlements{AllowedClaimPaths: c.grants}, []ClaimPathGrant{c.req})
			assert.Equal(t, !c.granted, r.IsOverRequest, "over-requested: %v", r.OverRequested)
		})
	}
}

func TestParseWRPRCClaims_GrantsCarryTheCredentialTypes(t *testing.T) {
	payload := []byte(`{
		"sub": "LEIXG-529900T8BM49AURSDO55",
		"entitlements": ["https://uri.etsi.org/19475/Entitlement/Service_Provider"],
		"credentials": [
			{"format": "dc+sd-jwt", "meta": {"vct_values": ["` + pidVCT + `"]}, "claim": [{"path": ["given_name"]}]},
			{"format": "mso_mdoc", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"}, "claim": [{"path": ["eu.europa.ec.eudi.pid.1", "age_over_18"]}]}
		]
	}`)
	ent, err := ParseWRPRCClaims(payload)
	require.NoError(t, err)
	require.Len(t, ent.AllowedClaimPaths, 2)
	assert.Equal(t, []string{pidVCT}, ent.AllowedClaimPaths[0].Types)
	assert.Equal(t, []string{"eu.europa.ec.eudi.pid.1"}, ent.AllowedClaimPaths[1].Types)
}

// A grant with a malformed type constraint would otherwise count as untyped
// and cover every credential type.
func TestParseWRPRCClaims_RefusesMalformedGrantTypes(t *testing.T) {
	for name, cred := range map[string]string{
		"empty vct_values":         `{"format": "dc+sd-jwt", "meta": {"vct_values": []}, "claim": [{"path": ["given_name"]}]}`,
		"string vct_values":        `{"format": "dc+sd-jwt", "meta": {"vct_values": "` + pidVCT + `"}, "claim": [{"path": ["given_name"]}]}`,
		"non-string entry":         `{"format": "dc+sd-jwt", "meta": {"vct_values": [1]}, "claim": [{"path": ["given_name"]}]}`,
		"empty entry":              `{"format": "dc+sd-jwt", "meta": {"vct_values": [""]}, "claim": [{"path": ["given_name"]}]}`,
		"empty doctype":            `{"format": "mso_mdoc", "meta": {"doctype_value": ""}, "claim": [{"path": ["ns", "x"]}]}`,
		"list doctype":             `{"format": "mso_mdoc", "meta": {"doctype_value": ["eu.europa.ec.eudi.pid.1"]}, "claim": [{"path": ["ns", "x"]}]}`,
		"doctype on an SD-JWT":     `{"format": "dc+sd-jwt", "meta": {"doctype_value": "eu.europa.ec.eudi.pid.1"}, "claim": [{"path": ["given_name"]}]}`,
		"vct on an mdoc":           `{"format": "mso_mdoc", "meta": {"vct_values": ["` + pidVCT + `"]}, "claim": [{"path": ["ns", "x"]}]}`,
		"doctype_values (no DCQL)": `{"format": "mso_mdoc", "meta": {"doctype_values": ["eu.europa.ec.eudi.pid.1"]}, "claim": [{"path": ["ns", "x"]}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			payload := []byte(`{"sub": "LEIXG-529900T8BM49AURSDO55",
				"entitlements": ["https://uri.etsi.org/19475/Entitlement/Service_Provider"],
				"credentials": [` + cred + `]}`)
			_, err := ParseWRPRCClaims(payload)
			assert.Error(t, err)
		})
	}
}

func TestParseWRPRCClaims_GrantWithoutTypeMetaStaysUntyped(t *testing.T) {
	payload := []byte(`{"sub": "LEIXG-529900T8BM49AURSDO55",
		"entitlements": ["https://uri.etsi.org/19475/Entitlement/Service_Provider"],
		"credentials": [{"format": "dc+sd-jwt", "meta": {"other": 1}, "claim": [{"path": ["given_name"]}]}]}`)
	ent, err := ParseWRPRCClaims(payload)
	require.NoError(t, err)
	require.Len(t, ent.AllowedClaimPaths, 1)
	assert.Empty(t, ent.AllowedClaimPaths[0].Types)
}

// One grant listing N types and N single-type requests for its claim cost
// one pass over the grants, not one type set per request (N^2).
func TestDetectOverRequestPaths_CoverageIsBuiltOncePerClaim(t *testing.T) {
	const n = 2000
	types := make([]string, n)
	requested := make([]ClaimPathGrant, n)
	for i := range types {
		types[i] = fmt.Sprintf("urn:example:type:%06d", i)
		requested[i] = ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"given_name"}, Types: []string{types[i]}}
	}
	ent := &RPEntitlements{AllowedClaimPaths: []ClaimPathGrant{{Format: "dc+sd-jwt", Path: []string{"given_name"}, Types: types}}}
	var res *OverRequestResult
	allocs := testing.AllocsPerRun(3, func() { res = DetectOverRequestPaths(ent, requested) })
	require.False(t, res.IsOverRequest)
	assert.Less(t, allocs, float64(20*n), "coverage rebuilt per request")
}

// Many paths of one credential share its type list: requesting each under
// one type must not copy the list once per path (claims x types memory).
func TestDetectOverRequestPaths_PathsShareTheirCredentialsTypeSet(t *testing.T) {
	const n = 2000
	types := make([]string, n)
	for i := range types {
		types[i] = fmt.Sprintf("urn:example:type:%06d", i)
	}
	grants := make([]ClaimPathGrant, n)
	requested := make([]ClaimPathGrant, n)
	for i := range grants {
		path := []string{fmt.Sprintf("claim_%d", i)}
		grants[i] = ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: types}
		requested[i] = ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{types[0]}}
	}
	ent := &RPEntitlements{AllowedClaimPaths: grants}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	res := DetectOverRequestPaths(ent, requested)
	runtime.ReadMemStats(&after)
	require.False(t, res.IsOverRequest)
	// One 2000-entry set plus per-path bookkeeping is well under 32 MiB; a
	// set per path would be hundreds.
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(32<<20))
}

func TestDetectOverRequestPaths_TypesFromSeveralCredentialsCombine(t *testing.T) {
	ent := &RPEntitlements{AllowedClaimPaths: []ClaimPathGrant{
		{Format: "dc+sd-jwt", Path: []string{"given_name"}, Types: []string{"urn:a"}},
		{Format: "dc+sd-jwt", Path: []string{"given_name"}, Types: []string{"urn:b"}},
	}}
	ok := DetectOverRequestPaths(ent, []ClaimPathGrant{{Format: "dc+sd-jwt", Path: []string{"given_name"}, Types: []string{"urn:a", "urn:b"}}})
	assert.False(t, ok.IsOverRequest, "each type covered by one of the grants")
	over := DetectOverRequestPaths(ent, []ClaimPathGrant{{Format: "dc+sd-jwt", Path: []string{"given_name"}, Types: []string{"urn:a", "urn:c"}}})
	assert.True(t, over.IsOverRequest)
}

// Many single-type grants for one path: the requested types are checked
// against one union set, built once and shared by every path with the same
// grants, not by scanning every grant list per type.
func TestGrantCoverage_UnionIsBuiltOnceAndShared(t *testing.T) {
	const n = 500
	var grants []ClaimPathGrant
	types := make([]string, n)
	for i := range types {
		types[i] = fmt.Sprintf("urn:example:type:%04d", i)
		one := []string{types[i]}
		grants = append(grants,
			ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"a"}, Types: one},
			ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"b"}, Types: one})
	}
	c := grantCoverage{grants: grants}
	for _, path := range []string{"a", "b"} {
		require.True(t, c.granted(ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{path}, Types: types}))
	}
	require.Len(t, c.combined, 1, "paths with the same grants share one union")
	for _, u := range c.combined {
		assert.Len(t, u, n)
	}
	assert.False(t, c.granted(ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"a"}, Types: []string{"urn:other"}}))
}

// Overlapping grants: 1,000 types on 1,000 paths plus a distinct single-type
// grant per path. Requests naming one type build no union, so memory stays
// linear in the WRPRC.
func TestDetectOverRequestPaths_OverlappingGrantsSingleTypeBuildNoUnions(t *testing.T) {
	const n = 1000
	shared := make([]string, n)
	for i := range shared {
		shared[i] = fmt.Sprintf("urn:example:type:%04d", i)
	}
	var grants, requested []ClaimPathGrant
	for i := 0; i < n; i++ {
		path := []string{fmt.Sprintf("claim_%d", i)}
		grants = append(grants,
			ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: shared},
			ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{fmt.Sprintf("urn:extra:%d", i)}})
		requested = append(requested, ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{shared[0]}})
	}
	c := grantCoverage{grants: grants}
	for _, r := range requested {
		require.True(t, c.granted(r))
	}
	assert.Empty(t, c.combined, "single-type requests must not build unions")
}

// Multi-type requests on such paths build unions only up to the budget;
// past it the claim is not granted (fail closed), never widened.
func TestGrantCoverage_UnionBudgetFailsClosed(t *testing.T) {
	const n = 1500 // 1500 unions of 1501 entries exceed the budget
	shared := make([]string, n)
	for i := range shared {
		shared[i] = fmt.Sprintf("urn:example:type:%04d", i)
	}
	var grants []ClaimPathGrant
	for i := 0; i < n; i++ {
		path := []string{fmt.Sprintf("claim_%d", i)}
		grants = append(grants,
			ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: shared},
			ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: []string{fmt.Sprintf("urn:extra:%d", i)}})
	}
	c := grantCoverage{grants: grants}
	granted, refused := 0, 0
	for i := 0; i < n; i++ {
		req := ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{fmt.Sprintf("claim_%d", i)}, Types: []string{shared[0], fmt.Sprintf("urn:extra:%d", i)}}
		if c.granted(req) {
			granted++
		} else {
			refused++
		}
	}
	assert.LessOrEqual(t, c.work, maxCoverageWork+1)
	assert.Positive(t, granted)
	assert.Positive(t, refused, "past the budget the claim is refused")
}

// N single-type grants and N separate single-type queries on one path: the
// probes are bounded per evaluation, and past the bound claims are refused,
// never granted.
func TestGrantCoverage_SplitQueriesAreBoundedAndFailClosed(t *testing.T) {
	const n = 2500 // ~n^2/2 = 3.1M probes unbounded
	var grants []ClaimPathGrant
	types := make([]string, n)
	for i := range types {
		types[i] = fmt.Sprintf("urn:example:type:%04d", i)
		grants = append(grants, ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"a"}, Types: []string{types[i]}})
	}
	c := grantCoverage{grants: grants}
	granted, refused := 0, 0
	for _, typ := range types {
		if c.granted(ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"a"}, Types: []string{typ}}) {
			granted++
		} else {
			refused++
		}
	}
	assert.LessOrEqual(t, c.work, maxCoverageWork+1)
	assert.Positive(t, granted)
	assert.Positive(t, refused, "past the work budget the claim is refused")
}

// Once a multi-type request built a path's union, later single-type
// requests on the path use it and probe nothing.
func TestGrantCoverage_SingleTypeReusesABuiltUnion(t *testing.T) {
	const n = 500
	var grants []ClaimPathGrant
	types := make([]string, n)
	for i := range types {
		types[i] = fmt.Sprintf("urn:example:type:%04d", i)
		grants = append(grants, ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"a"}, Types: []string{types[i]}})
	}
	c := grantCoverage{grants: grants}
	require.True(t, c.granted(ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"a"}, Types: types[:2]}))
	for _, typ := range types {
		require.True(t, c.granted(ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"a"}, Types: []string{typ}}))
	}
	// The union is built once; afterwards each request costs its types.
	before := c.work
	require.True(t, c.granted(ClaimPathGrant{Format: "dc+sd-jwt", Path: []string{"a"}, Types: []string{types[0]}}))
	assert.Equal(t, before+1, c.work)
}

// One query whose claims share a long type list, over many paths, on grants
// whose union covers it: every lookup is charged, so the work stays
// bounded and past the budget the claims are refused.
func TestGrantCoverage_ManyPathsManyTypesAreBounded(t *testing.T) {
	const n = 3000 // 3000 paths x 3000 types = 9M lookups unbounded
	types := make([]string, n)
	for i := range types {
		types[i] = fmt.Sprintf("urn:example:type:%04d", i)
	}
	half1, half2 := types[:n/2], types[n/2:]
	var grants, requested []ClaimPathGrant
	for i := 0; i < n; i++ {
		path := []string{fmt.Sprintf("claim_%d", i)}
		grants = append(grants,
			ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: half1},
			ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: half2})
		requested = append(requested, ClaimPathGrant{Format: "dc+sd-jwt", Path: path, Types: types})
	}
	c := grantCoverage{grants: grants}
	refused := 0
	for _, r := range requested {
		if !c.granted(r) {
			refused++
		}
	}
	assert.LessOrEqual(t, c.work, maxCoverageWork+1)
	assert.Positive(t, refused)
}

// Format-less grants match every request format; differently formatted
// queries must not grow the coverage cache without bound.
func TestGrantCoverage_FormatlessGrantsDoNotGrowTheCacheUnbounded(t *testing.T) {
	const n = 3000
	var grants []ClaimPathGrant
	for i := 0; i < n; i++ {
		grants = append(grants, ClaimPathGrant{Path: []string{"a"}, Types: []string{fmt.Sprintf("urn:t:%d", i)}})
	}
	c := grantCoverage{grants: grants}
	for i := 0; i < n; i++ {
		c.granted(ClaimPathGrant{Format: fmt.Sprintf("fmt-%d", i), Path: []string{"a"}, Types: []string{"urn:t:0"}})
	}
	refs := 0
	for _, pc := range c.memo {
		refs += len(pc.lists)
	}
	assert.LessOrEqual(t, c.work, maxCoverageWork+1)
	assert.Less(t, refs, maxCoverageWork)
	assert.Less(t, len(c.memo), n, "the budget stops caching")
}

// A long client-supplied format over many claims must not be copied into
// every cached key.
func TestDetectOverRequestPaths_LongFormatIsNotCopiedPerClaim(t *testing.T) {
	format := strings.Repeat("f", 100_000)
	const n = 2000 // copying the format per claim retains ~200 MB
	requested := make([]ClaimPathGrant, n)
	for i := range requested {
		requested[i] = ClaimPathGrant{Format: format, Path: []string{fmt.Sprintf("claim_%d", i)}, Types: []string{"urn:x"}}
	}
	ent := &RPEntitlements{AllowedClaimPaths: []ClaimPathGrant{{Format: "dc+sd-jwt", Path: []string{"given_name"}, Types: []string{"urn:x"}}}}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	res := DetectOverRequestPaths(ent, requested)
	runtime.ReadMemStats(&after)
	require.True(t, res.IsOverRequest)
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(32<<20))
}
