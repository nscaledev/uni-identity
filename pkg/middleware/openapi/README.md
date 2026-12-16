# `pkg/middleware/openapi`

This package is the request-trust assembly layer for UNI services.

## Intent

`pkg/middleware/openapi` turns transport-level facts, token facts, delegated identity facts, and
authorization facts into a single normalized request context for handlers.

This is where the platform model stops being a set of separate packages and starts becoming a live
request pipeline.

Its main responsibilities are:

- authenticate callers
- validate requests and responses against the OpenAPI contract
- derive or extract principal information
- resolve and cache ACLs
- inject normalized authorization, RBAC, and principal context for handlers

The package provides the common machinery used both by identity itself and by downstream UNI
services that rely on identity for token validation and ACL resolution.

## Two Request Paths

The package operates around two distinct trust paths.

### User To Service

- the caller presents a bearer token
- token validation establishes the actor identity by exchanging the source
  token for a UNI passport at identity's RFC 8693 token endpoint
- RBAC is resolved as that user or service account, against the identity ACL
  endpoint, exactly as before
- principal information is derived from the passport claims and projected
  onto the existing `userinfo` shape so handler code is unchanged

### Service To Service

- the caller must use mTLS
- the calling service identity comes from the client certificate
- a service that calls on behalf of another service can relay that service's
  client certificate in the relay header. The validator honours it only under
  the rules in [Relayed Client Certificates](#relayed-client-certificates)
- RBAC is resolved either as that service or as the intersection of that service and an impersonated principal
- principal information is required and is propagated explicitly

This distinction is central to how UNI services compose. `pkg/middleware/openapi` is the package
that keeps those two models separate while presenting handlers with one normalized interface.

## Trust Boundary Rules

- There are exactly two conceptual request-authentication paths: bearer-token user calls and mTLS
  service calls.
- Principal propagation is mandatory on service-to-service calls.
- For user-originated calls, principal information is derived from validated token/userinfo state.
- For service-originated calls, principal information is explicitly propagated and consumed as part
  of authorization.
- Service identity and delegated principal identity are separate concepts.
- ACL cache keys must distinguish direct calls from impersonated calls so cached results do not
  overgrant. Keys are also qualified by the authenticated issuer (`src_iss`), and every
  user-influenced segment is length-prefixed so a subject containing the join delimiter cannot be
  crafted to collide with another identity's key.
- ACL cache keys also carry a digest of the presented token. The ACL is a function of the presented
  token plus cluster state, not only of `(sub, srcIss)`. Two live tokens for the same subject can
  resolve to different ACLs, so they must never share a cache entry.
  - Example: a global group role binding
    ([`pkg/rbac/README.md#global-role-bindings`](../../rbac/README.md#global-role-bindings)) grants
    global authority from the groups asserted in the specific token presented, so a subject's next
    token can carry different groups and resolve to a different ACL.
  - Keying by token is strictly finer than keying by subject, so it can only under-share an entry,
    never over-share one.
  - The key carries a digest rather than the raw token, because cache keys live in a large LRU in
    every downstream service and must not themselves be credential material.
  - The mTLS system-account path leaves the token empty, so every system-account request gets the
    same constant digest. That is harmless: system-account ACLs do not depend on token content.
  - `--acl-cache-size` keeps its default of `1<<16` entries. Live tokens × scopes now bounds the
    population, rather than subjects × scopes, but with the default 1-minute TTL and a few hundred
    bytes per entry (key ≈ sub + srcIss + digest + scope, value = ACL), 65,536 entries is still
    single-digit megabytes. Eviction pressure appears only above roughly 1,000 distinct token+scope
    pairs per second, sustained.
  - Nobody measured the resulting hit-rate shift before deployment. The default rests on the sizing
    arithmetic above, and the hit rate is a post-deploy monitoring item.
  - A client that mints a fresh token per request misses the cache every time. That is a client-side
    anti-pattern to fix at the client, not a reason to grow the cache.
- OpenAPI validation, authentication, principal propagation, and ACL resolution are colocated so
  handlers receive already-normalized request context.

## Relayed Client Certificates

Terms:

- the relay header is `Unikorn-Client-Certificate`
  (`authorization.ClientCertificateHeader`)
- the relayed certificate is the certificate in the relay header
- the direct certificate is the one that the ingress verified
  (`Ssl-Client-Cert` with `Ssl-Client-Verify: SUCCESS`)

The validator (`validateAndAuthorize`, through `clientCertificate` in
`clientcert.go`) is the only reader of the relay header. It applies these rules
on every route, before OpenAPI validation:

1. A `Ssl-Client-Cert` header without `Ssl-Client-Verify: SUCCESS` gives 400.
2. No relay header, or an empty one: the request acts with its direct
   certificate, if any.
3. A relay header with no direct certificate: 401.
4. A relay header is present, and the direct or the relayed certificate does
   not parse: 401.
5. The relay header holds the direct certificate (same DER bytes, whatever the
   escaping): a direct call.
6. The common name (CN) of the direct certificate is not on the relayer list:
   401. The match is exact, and an empty CN never matches.
7. The relayed certificate does not verify against the client CA file for
   client authentication: 401. Also 401 when no file is configured, the file
   cannot be read, or it holds no certificate. The file is read at each check.
   The service does not check it at start.
8. Otherwise the request acts with the relayed certificate: its CN names the
   system account, and the bound-token check compares the token with it.

A refusal under rules 3, 4, 6 and 7 is a 401 through `errors.AccessDenied`. The
reason names the rule, never the cause. The cause goes to the log. A refusal
never falls back to the direct certificate.

Configuration (`Options.AddFlags`):

| Flag | Value | Default |
| --- | --- | --- |
| `--client-certificate-relayers` | CNs separated by commas | empty: no caller can relay |
| `--client-certificate-ca-file` | path of a PEM file with the client CA | empty: each relayed certificate is refused |

The identity chart sets both. The value `clientCertificateRelayers` holds the
relayer list. Its default lists the relaying services in
`charts/identity/values.yaml`, and an environment can replace it. The CA file is
`/var/run/client-ca/ca.crt`. It is a read-only mount of only the `ca.crt` key of
the Secret `<release>-client-certificate`. The ingress verifies client
certificates against the same Secret. The pod gets no private key, and a renewed
CA reaches the running pod.

A service that imports the validator gets the two `Options` fields with empty
values: no relayer and no CA file. A service that calls `Options.AddFlags` sets
them with the two flags. A service that builds `Options` in code sets the two
fields in code. With a library version that has these rules, the service refuses
each relayed certificate that is not the direct certificate until it sets both.
It must list each service that calls it on behalf of another caller. It must
also set the CA file to the client CA that its ingress verifies client
certificates against. A request with no relay header, or with the caller's own
certificate in it, acts with the direct certificate, if any (rules 2 and 5).

Relaying is implicit. `CertificateRequestMutator` writes the client certificate
of the request context, when there is one, into the relay header of each call.
Clients built with `APIClient` or `ControllerClient` of `pkg/client`, and the
remote authorizer of `pkg/middleware/openapi/remote`, add it. The validator puts
the client certificate into the authentication context only, not into the
handler context. So the calls that the remote authorizer makes while it
authenticates a request relay it, and the calls that a handler makes relay
nothing. A service that authenticates its mTLS callers through the remote
authorizer of identity is a relayer. Identity must list its CN in
`clientCertificateRelayers`.

Limits:

- The rules trust the ingress headers, so a caller that reaches the pod without
  the ingress can set them too.
- Revocation is not checked.
- A listed relayer can present the certificate of any service, because a
  certificate is not a secret. The list bounds who has that power.
- A relaying service that runs a library version without these rules passes on
  each inbound relay header with no check. This includes a caller with no
  client certificate. Each service that imports the validator must take a
  library version with these rules and set the two flags.
- The remote authorizer keeps the passport of a bearer token in a cache. Until
  the passport expires, a cache hit accepts the token with no check of the
  client certificate.

## Local And Remote Modes

The package has two important integration modes:

- `local`, used by the identity service itself, where token validation and ACL resolution are handled
  directly against local `oauth2` and `rbac`
- `remote`, used by other services, where bearer tokens are exchanged at identity for a UNI passport
  and ACLs are fetched back from identity over the service client path

The shared `openapi` middleware layer defines the common request pipeline and the cache/propagation
rules across both modes.

### Remote Token Exchange

The `remote` authorizer's bearer-token path is exchange-backed. On a cache miss it performs RFC 8693
token exchange against identity's `/oauth2/v2/token` endpoint, decodes the returned passport claims
(without local signature verification — trust is established by the channel, not by JWKS), and
populates the existing `authorization.Info` and `userinfo` structures. The cached value is the
passport claims payload, and the per-entry TTL is derived from the passport's `exp` claim minus a
10 s clock-skew fudge. Identity caps the passport expiry to the source token's expiry before
minting it, so middleware does not need to parse the source token locally.

The exchange path fails closed. Token-endpoint responses project to the API edge as follows:

- 401 (subject token rejected, `ErrTokenExchangeUnauthorized`) → `access-denied` (401)
- 400 with RFC 6749 §5.2 `error=invalid_scope` (subject token valid, scope not granted,
  `ErrTokenExchangeForbidden`) → `forbidden` (403)
- Everything else → `server_error` (500): 5xx and transport or timeout failures
  (`ErrTokenExchangeUnavailable`), any other non-2xx such as a 400 with another `error` code or
  an unclassified 4xx (`ErrTokenExchangeFailed`), a 200 with a malformed body
  (`ErrTokenExchangeInvalidResponse`) or no token (`ErrTokenExchangeMissingAccessToken`), and a
  request that cannot be built.
- Malformed or temporally invalid passport after a successful exchange → 500

Only identity's own 401 becomes a 401. A 401 tells the client its credentials are bad, so the
console drops them and the user signs in again, which loads identity further: answering 401 for an
identity failure would make a slow identity log every console user out. Every case still
refuses the request. The middleware does not return 502/503/504 either, as clients are not expected
to honour `Retry-After`.

Known gap: identity's token endpoint itself still answers 401 when an Auth0 key fetch inside the
check fails, not only when the token is bad (go-oidc reports the failed fetch as an invalid token),
and that 401 passes through here unchanged. The token check reads Kubernetes state only from the
informer cache, so a "not found" there is usually a real rejection but can be informer lag, such as a
token written moments ago, which clears once the watch delivers it. A missing informer or a cancelled
context inside the check also comes back as 401, not 5xx.

Passport decoding rejects both expired (`exp` ≤ now) and not-yet-valid (`nbf` > now) tokens. There
is no fallback to the legacy userinfo path. Passports are consumed in-process and are never
forwarded on outbound calls — internal service-to-service communication continues to use mTLS plus
`X-Principal` exactly as before.

## Validation Error Disclosure

Request and response schema validation are both performed here, and the two get very different
treatment on the way out.

**Request** validation failures are returned to the caller, so they go through
`clientValidationError`, which builds a description from the location of the fault and a reason.
`err.Error()` must never be used here. kin-openapi appends the whole schema and the value that
failed validation to a schema error, and prints the unparsable value in a parse error, so returning
it echoes the request body — bearer tokens included — back to the caller (OWASP API8:2023,
CWE-209). The specific fields that may and may not be used are recorded in the comments on
`schemaErrorDescription` and `parseErrorDescription`; the short version is that only the statically
written `Reason` fields are safe, and `Error()`, `Origin`, `Value` and `Cause` are not.

Two things this deliberately does not promise:

- Reasons may name a property the caller sent, and may quote `enum` or `const` values from the
  schema. Both are published API contract and both are needed to correct the request, so both are
  allowed. What is excluded is the caller's own data and anything naming the implementation — which
  is why the `format` reason is rewritten rather than passed on, as the library's version quotes its
  own internal regex rather than the format name.
- The library detail is not logged. Core's `errors.Error.Write` logs the description we build, so
  the fault is still recorded, but the raw error is not attached, as it would relocate the caller's
  credentials into the log store.

This is not solely a `kin-openapi` 0.144.0 problem. On 0.132.0 the same code path already returned
the full body for JSON requests; what 0.144.0 changed is form-encoded bodies, where absent
properties stopped being decoded as nil, so a missing required property now fails the object-level
`required` check whose error value is the entire decoded body. The token endpoint is form encoded,
which is how it surfaced.

**Response** validation failures never reach the client as a body, so they keep the library's full
rendering. The schema and the offending value are the whole point: that output is what tells you
which part of a handler response does not match the specification.

### Development Mode And Production

Response-body validation (`--runtime-schema-validation`, default on) buffers every response
and copies it into a string for the panic message. kin-openapi then copies the body again and
decodes it into generic maps. Each request allocates about 20 times the body size.
`BenchmarkResponseValidation` measures the cost. The mode exists to catch contract drift
during development and in CI, where a validation failure panics by default.

To turn it off in production, set the chart value `server.runtimeSchemaValidation: false`.
The chart then renders `--runtime-schema-validation=false`. The chart renders
`server.extraFlags` after this flag, so a conflicting flag in `server.extraFlags` wins.
Development environments keep the default. CI runs the integration suite twice, once with each
setting. This flag does not change request validation, which stays on everywhere.

The known issue below applies wherever response validation stays on.

### Known Issue: Response Validation On Token Endpoints

`runtimeSchemaValidationPanic` defaults to on, and the panic text includes the response body. On
`/oauth2/v2/token` that body contains a freshly minted access token, so a response schema mismatch
writes a live credential into the pod log, and the panic aborts the connection rather than
returning a clean 500. Nothing installs a recovery middleware. Response validation is a
development aid, so this is not urgent, but the token endpoints want either redaction or the panic
disabled before anyone leans on it in production.

## Ingress And Header Invariants

The package trusts the ingress headers `Ssl-Client-Cert` and
`Ssl-Client-Verify`, which the ingress sets after it verifies the client
certificate. A caller that reaches the service without the ingress can set them
too, so network access to the pod is part of the security boundary.

The relay header is not an ingress invariant: any caller can set it, and the
validator checks it (see
[Relayed Client Certificates](#relayed-client-certificates)).

## Caveats

- This package contains real trust-boundary logic, not just glue code.
- Some transitional behaviour still exists around principal extraction and historical propagation
  formats; these paths should be reviewed as deletion candidates rather than normalized into the
  long-term design.
- Remote bearer-token validation depends on an identity round-trip per cache miss; cache hits avoid
  it. Phase 2 deliberately does not introduce downstream JWKS verification — the trust model for
  passports remains channel-scoped to identity rather than signature-scoped per service.

## TODO

- Remove the legacy principal extraction/verification fallback once all callers use the current
  propagation model.

## Related Documentation

- [`pkg/oauth2`](../../oauth2/README.md), which establishes bearer-token actor identity and session state
- [`pkg/principal`](../../principal/README.md), which defines delegated identity propagation
- [`pkg/rbac`](../../rbac/README.md), which converts identity and principal context into effective ACLs
- [`pkg/jose`](../../jose/README.md), which underpins token cryptography and JWKS publication
