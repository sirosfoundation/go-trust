package rpcert

import (
	"context"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ─── CheckWRPACWRPRCPresentationBinding ──────────────────────────────────────

func TestPresentationBinding_DirectMatch(t *testing.T) {
	// No `act` claim — the direct case, delegated to the RPRC_16 binding.
	ent := &RPEntitlements{Subject: WRPRCSubject{ID: "LEIXG-123"}}
	assert.NoError(t, CheckWRPACWRPRCPresentationBinding("LEIXG-123", ent))
}

func TestPresentationBinding_DirectMismatch(t *testing.T) {
	ent := &RPEntitlements{Subject: WRPRCSubject{ID: "LEIXG-999"}}
	err := CheckWRPACWRPRCPresentationBinding("LEIXG-123", ent)
	var bindErr *BindingError
	require.True(t, errors.As(err, &bindErr))
}

func TestPresentationBinding_IntermediatedMatch(t *testing.T) {
	// The WRPRC names the intermediary in `act`; the presenting WRPAC is the
	// INTERMEDIARY's access certificate and binds to it, not to the fronted
	// RP named in `sub`.
	ent := &RPEntitlements{
		Subject:            WRPRCSubject{ID: "LEIXG-FRONTED-RP"},
		ActingIntermediary: "LEIXG-INTERMEDIARY",
	}
	assert.NoError(t, CheckWRPACWRPRCPresentationBinding("LEIXG-INTERMEDIARY", ent))
}

func TestPresentationBinding_IntermediatedMismatch(t *testing.T) {
	ent := &RPEntitlements{
		Subject:            WRPRCSubject{ID: "LEIXG-FRONTED-RP"},
		ActingIntermediary: "LEIXG-RECORDED-INTERMEDIARY",
	}
	err := CheckWRPACWRPRCPresentationBinding("LEIXG-SOMEONE-ELSE", ent)
	require.Error(t, err)

	var bindErr *IntermediaryBindingError
	require.True(t, errors.As(err, &bindErr))
	assert.Equal(t, "LEIXG-SOMEONE-ELSE", bindErr.WRPACOrgID)
	assert.Equal(t, "LEIXG-RECORDED-INTERMEDIARY", bindErr.ActingIntermediary)
	assert.Contains(t, err.Error(), "LEIXG-SOMEONE-ELSE")
	assert.Contains(t, err.Error(), "LEIXG-RECORDED-INTERMEDIARY")
}

func TestPresentationBinding_IntermediatedWithDirectOrgIDFails(t *testing.T) {
	// The fronted RP's own org ID presenting an intermediated WRPRC must NOT
	// pass: the registrar issued the certificate to the intermediary, and
	// the fronted RP presenting it itself is exactly the confusion the
	// binding exists to prevent.
	ent := &RPEntitlements{
		Subject:            WRPRCSubject{ID: "LEIXG-FRONTED-RP"},
		ActingIntermediary: "LEIXG-INTERMEDIARY",
	}
	err := CheckWRPACWRPRCPresentationBinding("LEIXG-FRONTED-RP", ent)
	var bindErr *IntermediaryBindingError
	require.True(t, errors.As(err, &bindErr))
}

func TestPresentationBinding_EmptyWRPACOrgID(t *testing.T) {
	// No org ID extracted — the check cannot enforce; both shapes pass.
	direct := &RPEntitlements{Subject: WRPRCSubject{ID: "LEIXG-999"}}
	assert.NoError(t, CheckWRPACWRPRCPresentationBinding("", direct))
	intermediated := &RPEntitlements{
		Subject:            WRPRCSubject{ID: "LEIXG-999"},
		ActingIntermediary: "LEIXG-888",
	}
	assert.NoError(t, CheckWRPACWRPRCPresentationBinding("", intermediated))
}

func TestPresentationBinding_NilWRPRC(t *testing.T) {
	assert.NoError(t, CheckWRPACWRPRCPresentationBinding("LEIXG-123", nil))
}

// ─── CheckWRPACWRPRCBinding ──────────────────────────────────────────────────

func TestCheckWRPACWRPRCBinding_Match(t *testing.T) {
	ent := &RPEntitlements{Subject: WRPRCSubject{ID: "LEIXG-123"}}
	err := CheckWRPACWRPRCBinding("LEIXG-123", ent)
	assert.NoError(t, err)
}

func TestCheckWRPACWRPRCBinding_Mismatch(t *testing.T) {
	ent := &RPEntitlements{Subject: WRPRCSubject{ID: "LEIXG-999"}}
	err := CheckWRPACWRPRCBinding("LEIXG-123", ent)
	require.Error(t, err)

	var bindErr *BindingError
	require.True(t, errors.As(err, &bindErr))
	assert.Equal(t, "LEIXG-123", bindErr.WRPACOrgID)
	assert.Equal(t, "LEIXG-999", bindErr.WRPRCSubID)
	assert.Contains(t, err.Error(), "LEIXG-123")
	assert.Contains(t, err.Error(), "LEIXG-999")
}

func TestCheckWRPACWRPRCBinding_EmptyWRPACOrgID(t *testing.T) {
	ent := &RPEntitlements{Subject: WRPRCSubject{ID: "LEIXG-999"}}
	// wrpac org absent — cannot enforce; expect no error
	assert.NoError(t, CheckWRPACWRPRCBinding("", ent))
}

func TestCheckWRPACWRPRCBinding_EmptyWRPRCSubID(t *testing.T) {
	ent := &RPEntitlements{Subject: WRPRCSubject{ID: ""}}
	assert.NoError(t, CheckWRPACWRPRCBinding("LEIXG-123", ent))
}

func TestCheckWRPACWRPRCBinding_NilWRPRC(t *testing.T) {
	assert.NoError(t, CheckWRPACWRPRCBinding("LEIXG-123", nil))
}

// ─── DCQLPolicyEvaluator ──────────────────────────────────────────────────────

func TestStrictDCQLPolicyEvaluator_AllowsMatchingTypes(t *testing.T) {
	ev := StrictDCQLPolicyEvaluator{}
	ent := &RPEntitlements{
		RPIdentifier: "rp1",
		ProvidedAttestations: []CredentialQuery{
			{Format: "vc+sd-jwt", Meta: map[string]interface{}{"vct": "eu.europa.ec.eudi.pid.1"}},
			{Format: "mso_mdoc", Meta: map[string]interface{}{"doctype": "org.iso.18013.5.1.mDL"}},
		},
	}
	result := ev.Evaluate(context.Background(), ent, []string{"eu.europa.ec.eudi.pid.1"})
	assert.True(t, result.Allowed)
	assert.Empty(t, result.OverRequestedTypes)
}

func TestStrictDCQLPolicyEvaluator_BlocksOverRequest(t *testing.T) {
	ev := StrictDCQLPolicyEvaluator{}
	ent := &RPEntitlements{
		RPIdentifier: "rp1",
		ProvidedAttestations: []CredentialQuery{
			{Format: "vc+sd-jwt", Meta: map[string]interface{}{"vct": "eu.europa.ec.eudi.pid.1"}},
		},
	}
	result := ev.Evaluate(context.Background(), ent, []string{"eu.europa.ec.eudi.pid.1", "org.iso.18013.5.1.mDL"})
	assert.False(t, result.Allowed)
	assert.Contains(t, result.OverRequestedTypes, "org.iso.18013.5.1.mDL")
	assert.Contains(t, result.Message, "AUTHZ-ATT-01-FAIL")
}

func TestStrictDCQLPolicyEvaluator_CaseInsensitive(t *testing.T) {
	ev := StrictDCQLPolicyEvaluator{}
	ent := &RPEntitlements{
		RPIdentifier: "rp1",
		ProvidedAttestations: []CredentialQuery{
			{Format: "vc+sd-jwt", Meta: map[string]interface{}{"vct": "EU.EUROPA.EC.EUDI.PID.1"}},
		},
	}
	result := ev.Evaluate(context.Background(), ent, []string{"eu.europa.ec.eudi.pid.1"})
	assert.True(t, result.Allowed)
}

func TestStrictDCQLPolicyEvaluator_MatchesVctValues(t *testing.T) {
	// vct_values is the array form used in some DCQL profiles
	ev := StrictDCQLPolicyEvaluator{}
	ent := &RPEntitlements{
		RPIdentifier: "rp1",
		ProvidedAttestations: []CredentialQuery{
			{Format: "vc+sd-jwt", Meta: map[string]interface{}{
				"vct_values": []interface{}{"eu.europa.ec.eudi.pid.1", "eu.europa.ec.eudi.pid.2"},
			}},
		},
	}
	result := ev.Evaluate(context.Background(), ent, []string{"eu.europa.ec.eudi.pid.2"})
	assert.True(t, result.Allowed)
}

func TestStrictDCQLPolicyEvaluator_EmptyAttestationsSkipsEnforcement(t *testing.T) {
	ev := StrictDCQLPolicyEvaluator{}
	ent := &RPEntitlements{RPIdentifier: "rp1"} // no attestations
	result := ev.Evaluate(context.Background(), ent, []string{"anything"})
	assert.True(t, result.Allowed, "no registered types means cannot enforce; should permit")
}

func TestStrictDCQLPolicyEvaluator_NoRequestedTypes(t *testing.T) {
	ev := StrictDCQLPolicyEvaluator{}
	ent := &RPEntitlements{ProvidedAttestations: []CredentialQuery{{Format: "vc+sd-jwt"}}}
	result := ev.Evaluate(context.Background(), ent, nil)
	assert.True(t, result.Allowed)
}

func TestPermissiveDCQLPolicyEvaluator_AlwaysAllows(t *testing.T) {
	ev := PermissiveDCQLPolicyEvaluator{}
	ent := &RPEntitlements{
		RPIdentifier: "rp1",
		ProvidedAttestations: []CredentialQuery{
			{Format: "vc+sd-jwt", Meta: map[string]interface{}{"vct": "eu.europa.ec.eudi.pid.1"}},
		},
	}
	result := ev.Evaluate(context.Background(), ent, []string{"eu.europa.ec.eudi.pid.1", "org.iso.18013.5.1.mDL"})
	assert.True(t, result.Allowed, "permissive evaluator must always allow")
	assert.NotEmpty(t, result.OverRequestedTypes, "but still reports over-requested types")
	assert.Contains(t, result.Message, "WARN")
}

// ─── TrustEvaluationError ────────────────────────────────────────────────────

func TestTrustEvaluationError_ErrorString(t *testing.T) {
	e := NewTrustEvaluationError(ErrCodeTrustAnchorInvalid, "signer not in LoTE", nil)
	assert.Contains(t, e.Error(), "TRUST_ANCHOR_INVALID")
	assert.Contains(t, e.Error(), "signer not in LoTE")
}

func TestTrustEvaluationError_WithCause(t *testing.T) {
	cause := errors.New("x509: certificate expired")
	e := NewTrustEvaluationError(ErrCodeCertificateInvalid, "validation failed", cause)
	assert.Contains(t, e.Error(), "CERTIFICATE_INVALID")
	assert.Contains(t, e.Error(), "x509: certificate expired")
	assert.ErrorIs(t, e, cause)
}

func TestTrustEvaluationError_Codes(t *testing.T) {
	codes := []TrustEvaluationErrorCode{
		ErrCodeTrustAnchorInvalid,
		ErrCodeCertificateInvalid,
		ErrCodeBindingFailed,
		ErrCodeWrongEntitlement,
		ErrCodeRegistrationInvalid,
		ErrCodeAttestationTypeNotRegistered,
		ErrCodeIntermediaryNotAuthorized,
	}
	for _, code := range codes {
		e := NewTrustEvaluationError(code, "test", nil)
		assert.Equal(t, code, e.Code)
	}
}

func TestBindingError_ErrorString(t *testing.T) {
	e := &BindingError{WRPACOrgID: "A", WRPRCSubID: "B"}
	assert.Contains(t, e.Error(), "A")
	assert.Contains(t, e.Error(), "B")
	assert.Contains(t, e.Error(), "ARF RPRC_16")
}

// ─── Service-level binding (Stefan Santesson convention) ─────────────────────

func TestCheckWRPACWRPRCServiceBinding_Match(t *testing.T) {
	// Both sides carry the same service_identifier — should pass.
	ent := &RPEntitlements{ServiceIdentifier: "https://pts.se/service/registry"}
	err := CheckWRPACWRPRCServiceBinding("https://pts.se/service/registry", ent)
	assert.NoError(t, err)
}

func TestCheckWRPACWRPRCServiceBinding_Mismatch(t *testing.T) {
	// Service identifiers differ — should fail with ServiceBindingError.
	ent := &RPEntitlements{ServiceIdentifier: "https://pts.se/service/payment"}
	err := CheckWRPACWRPRCServiceBinding("https://pts.se/service/registry", ent)
	require.Error(t, err)
	var svcErr *ServiceBindingError
	require.True(t, errors.As(err, &svcErr))
	assert.Equal(t, "https://pts.se/service/registry", svcErr.WRPACServiceID)
	assert.Equal(t, "https://pts.se/service/payment", svcErr.WRPRCServiceID)
	assert.Contains(t, svcErr.Error(), "0.4.0.19475.99.1")
}

func TestCheckWRPACWRPRCServiceBinding_WRPACAbsent(t *testing.T) {
	// The WRPRC is bound to a service and the WRPAC names none: a WRPAC of
	// the same organisation without the attribute must not take over a
	// service-bound WRPRC, so the check fails closed.
	ent := &RPEntitlements{ServiceIdentifier: "https://pts.se/service/registry"}
	err := CheckWRPACWRPRCServiceBinding("", ent)
	require.Error(t, err)
	var sbe *ServiceBindingError
	require.ErrorAs(t, err, &sbe)
	assert.Empty(t, sbe.WRPACServiceID)
	assert.Contains(t, err.Error(), "the WRPAC carries none")
}

func TestCheckWRPACWRPRCServiceBinding_WRPRCAbsent(t *testing.T) {
	// WRPRC has no service_identifier (pre-convention WRPRC) — skip check.
	ent := &RPEntitlements{ServiceIdentifier: ""}
	assert.NoError(t, CheckWRPACWRPRCServiceBinding("https://pts.se/service/registry", ent))
}

func TestCheckWRPACWRPRCServiceBinding_BothAbsent(t *testing.T) {
	// Neither side carries service_identifier — check not applicable.
	ent := &RPEntitlements{}
	assert.NoError(t, CheckWRPACWRPRCServiceBinding("", ent))
}

func TestCheckWRPACWRPRCServiceBinding_NilWRPRC(t *testing.T) {
	assert.NoError(t, CheckWRPACWRPRCServiceBinding("https://pts.se/service/registry", nil))
}

func TestServiceBindingError_ErrorString(t *testing.T) {
	e := &ServiceBindingError{
		WRPACServiceID: "https://pts.se/service/a",
		WRPRCServiceID: "https://pts.se/service/b",
	}
	msg := e.Error()
	assert.Contains(t, msg, "https://pts.se/service/a")
	assert.Contains(t, msg, "https://pts.se/service/b")
	assert.Contains(t, msg, "0.4.0.19475.99.1")
	assert.Contains(t, msg, "pending ETSI standardisation")
}

func TestErrCodeServiceBindingFailed(t *testing.T) {
	e := NewTrustEvaluationError(ErrCodeServiceBindingFailed, "service mismatch", nil)
	assert.Equal(t, ErrCodeServiceBindingFailed, e.Code)
	assert.Contains(t, e.Error(), "SERVICE_BINDING_FAILED")
}

func TestWRPACServiceIdentifier(t *testing.T) {
	assert.Empty(t, WRPACServiceIdentifier(nil))

	cert := &x509.Certificate{}
	cert.Subject.Names = []pkix.AttributeTypeAndValue{{Type: asn1.ObjectIdentifier{2, 5, 4, 97}, Value: "LEIXG-X"}}
	assert.Empty(t, WRPACServiceIdentifier(cert))

	cert.Subject.Names = append(cert.Subject.Names, pkix.AttributeTypeAndValue{Type: oidWRPACServiceIdentifierASN1, Value: "https://services.example/a"})
	assert.Equal(t, "https://services.example/a", WRPACServiceIdentifier(cert))
}
