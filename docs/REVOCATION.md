# X.509 revocation checking

A registry that validates a certificate chain checks whether the certificates
on the validated path are revoked. It checks every certificate except the
trust anchor that ends the path. A trust anchor is trusted directly, and the
way to revoke one is to remove it from the trusted list.

The registries that check revocation are `mdociaca`, `vical`, `mdocrical`,
`etsi`, `lote`, `whitelist` and `systemcertpool`. The `whitelist` registry
checks only chains it validates to the system or additional trusted roots: a
certificate pinned by `x509_hash` is a trust anchor in its own right.

The `fidomds3` registry is not covered. It takes authenticator revocation
from the FIDO Metadata Service status reports, and FIDO attestation
certificates do not normally name a CRL or OCSP responder.

The `etsi` registry and the `whitelist` registry configured on the command
line (without a configuration file) check in the default `warn` mode.

## Modes

Each of these registries has a `revocation_mode` setting:

| Mode | Revoked | Undetermined |
|------|---------|--------------|
| `warn` (default) | allowed, with a warning | allowed, with a warning |
| `fail` | denied | denied, reported as a failure to evaluate |
| `off` | not checked | not checked |

`warn` is the default, including when the setting is absent or empty, so
enabling the check changes no decision a deployment already gets. A
deployment that wants revoked and unverifiable certificates refused sets
`fail`. Any value other than these three is a configuration error, and `gt`
does not start.

```yaml
registries:
  vical:
    enabled: true
    vical_provider_url: https://vical.example/vical
    revocation_mode: fail
```

## Where the answer comes from

For each certificate, `gt` first tries the CRL distribution points in the
certificate, in order. If none of them gives an answer, it tries the
certificate's OCSP responders. Only `http` and `https` locations are used.

A CRL gives an answer only when it meets all of these conditions:

- It is issued under the certificate issuer's name.
- Its signature verifies under the issuer's key. That key must allow
  `cRLSign`, and SHA-1 and MD5 signatures are refused.
- It is a complete CRL for the certificate. Delta CRLs, indirect CRLs and
  CRLs partitioned by reason are refused, and so are CRLs restricted to
  another kind of certificate or published for another distribution point.
- It has no critical extension that `gt` does not handle.

A CRL that meets those conditions and lists the certificate means revoked,
even if the CRL is out of date. A CRL that does not list the certificate
means good only if it is current, that is, before its `nextUpdate`.

An OCSP response gives an answer only when it names the certificate's
issuer (both issuer hashes of its CertID match) and is signed by the issuer,
or by a responder certificate the issuer signed with the `id-kp-OCSPSigning`
extended key usage, that allows digital signatures and carries no critical
extension go-trust does not handle, and that is valid now. Unless it carries
`id-pkix-ocsp-nocheck`, such a responder certificate must also be on a
current CRL of the issuer that does not list it. A "good" answer must also be
current; a "revoked" answer counts whenever it was signed.

CRLs and OCSP responses are cached until their `nextUpdate`, and never for
more than an hour. A failed fetch is cached for a minute. The caches hold at
most 128 MiB together (a larger answer is used but not cached), and at most four fetches run at once.

A certificate that names no CRL distribution point and no OCSP responder is
**good**, with `"source": "none"`: its issuer signed it without a revocation
channel, so nothing can revoke it. These extensions are covered by the
issuer's signature and cannot be removed from the certificate. A certificate that names
only sources `gt` cannot fetch (an `ldap:` URL, a distribution point without
a URI) is not in this case: it is undetermined.

The status is **undetermined** in these cases:

- every location was unreachable or gave no usable answer;
- the CRLs and responses that were fetched were out of date.

## In the evaluation response

When the decision is allow, `context.reason.revocation` describes the check:

```json
{
  "mode": "fail",
  "state": "good",
  "checked_at": "2026-12-21T10:00:00Z",
  "certificates": [
    {"subject": "CN=Document Signer", "serial": "1A2B", "state": "good", "source": "crl"}
  ]
}
```

In `warn` mode, a revoked or undetermined certificate is allowed, and the
`revocation` member lists every certificate on the path and also carries a
`warning`. Under the `best_match` strategy, the selected registry's
`revocation` member is kept.

In `fail` mode:

- A revoked certificate is denied with `reason.code`
  `"certificate_revoked"`. This is a trust verdict.
- An undetermined status is denied with `reason.code`
  `"revocation_undetermined"`, and the response is marked as a failure to
  evaluate: `reason.evaluation_status` is `"error"`. A client can tell this
  apart from "not trusted", for example to retry later.

## Upgrading

Before this change these registries did not check revocation. In the
default `warn` mode they now check and report, and allow what they allowed
before. A check adds a fetch per CRL or OCSP location; answers are cached as
described above. To deny revoked and unverifiable certificates, set
`revocation_mode: fail`. With `fail`, a deployment needs the following to
keep allowing certificates:

- Its document signer and reader certificates (and any intermediates) name
  a CRL distribution point or an OCSP responder.
- `gt` can reach those locations. CRL fetches go through the same SSRF-safe
  client as other fetches, so private addresses are refused.

A deployment that does not want the fetches at all sets
`revocation_mode: off`.
