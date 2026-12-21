# Policy selection

A policy decides how a request is judged: which registries it may use and
which constraints apply. `gt` chooses one policy per request, from the
request's `action.name` and, where policies are typed, from the credential
types the request names.

## Which policy a request gets

Each policy answers for one action. By default that is its own name, the key
under `policies.policies`. A policy can set `action` to answer for another
action, and `credential_types` to cover only some credentials:

```yaml
policies:
  policies:
    pid-provider:
      action: credential-issuer
      credential_types:
        - eu.europa.ec.eudi.pid.1     # mdoc doctype
        - urn:eudi:pid:1              # SD-JWT VC vct
      registries: [pid-anchors]
      constraints: { require_key_binding: true, allowed_key_types: [x5c] }
    credential-issuer:                # catch-all for other issuers
      registries: [eaa-anchors]
      constraints: { require_key_binding: true }
```

The credential types of a request are the values of `credential_types` and
`doc_type`, in `action.parameters` or the request context.
`credential_types` may be a string or a list of strings; `doc_type` is a
single string, as VICAL reads it.

For a request with action A:

1. With no action, the default policy applies.
2. If no policy answers for A, `fail_closed_on_unknown_action` decides: the
   request is denied (the default), or judged by the default policy.
3. If a policy for A covers one of the request's credential types, it
   applies. If the request's types are covered by more than one policy, the
   request is denied, so a caller names the types of one credential per
   request (its vct, its doctype, or both).
4. Otherwise the policy for A without `credential_types`, the catch-all,
   applies. A request that names no credential type only ever gets the
   catch-all.
5. With no catch-all, the request is denied with
   `"no policy defined for these credential types"`. A deployment that
   anchors only PID providers this way denies every other issuer, instead of
   judging it against PID anchors.

If an action has typed policies, a request with unreadable credential types
is denied: `credential_types` must be a string or a list of strings, and
`doc_type` a string. For other actions, the types are not used to choose a
policy.

Registries judge the types that chose the policy. Where an action has typed
policies, `credential_types` reaches them as the full list read above, and
VICAL, when the request has no `doc_type`, accepts only an entry listed for
one of the request's types that the chosen policy covers.

`gt` does not start when two policies cover the same credential type for one
action, when one action has two catch-alls, or when a policy lists an empty
or repeated type.

## Scoping registries from the policy

Once callers send only the role, the action name no longer says which lists
count. The policy can say it instead:

```yaml
pid-provider:
  action: credential-issuer
  credential_types: [eu.europa.ec.eudi.pid.1, urn:eudi:pid:1]
  lote:      { scheme_types: ["http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList"] }
  whitelist: { lists: [pid-issuers] }
```

- `lote.scheme_types` replaces `registries.lote.role_scheme_types` for the
  requests this policy judges, and counts as a role for `require_role`.
- `whitelist.lists` replaces the whitelist's `actions` mapping for those
  requests. `trusted_subjects` counts only if it is named. A list the
  whitelist does not define matches no subject; `gt` warns about it at
  startup.

Without these settings, both registries scope by action name as before.

## Existing configurations

A policy without `action` and `credential_types` answers for its own name and
for every request naming that action, which is how policies have always been
matched. A configuration that does not use the two settings behaves as
before.

## Startup warnings

`gt` warns, and still starts, when:

- a policy answers for `pid-provider`, `mdl-issuer`, `mdoc-issuer` or
  `mdoc-verifier`. Callers that send `credential-issuer` or
  `credential-verifier` with `credential_types` do not reach such a policy.
  Restate it with `action` and `credential_types`;
- `registries.lote.role_scheme_types` maps an action no policy answers for.
  Scope the registry from the policy instead (see above).
  With `fail_closed_on_unknown_action` in force, such a request is denied
  before the registry sees it, so the mapping has no effect.

A request denied because no policy answers for its action is logged with the
actions policies do answer for.

## Moving to role actions

A caller that names the role in `action.name` (`credential-issuer`,
`credential-verifier`) and the credential in `credential_types` reaches typed
policies. To move a deployment whose policies are keyed `mdl-issuer`,
`mdoc-issuer` or `mdoc-verifier`:

1. Upgrade `gt`.
2. Add `action` and `credential_types` to those policies, for example
   `mdl-issuer: {action: credential-issuer, credential_types: [org.iso.18013.5.1.mDL], ...}`.
   Move any `role_scheme_types` or whitelist `actions` entry for the old name
   into the policy's `lote` or `whitelist` block. A policy that sets `action`
   no longer answers for its own name, so do this when the caller switches,
   or keep a copy under the old name until then.
3. Switch the caller.
