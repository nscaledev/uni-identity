# `pkg/apis/unikorn/v1alpha1`

This package defines the persisted Kubernetes resource contract for the identity service.
It is the canonical schema for identity-owned resources and also implements the common
controller-facing helper contract expected by the shared `core` libraries.

## Intent

The package owns the `identity.unikorn-cloud.org/v1alpha1` API group and the types
stored behind the current identity API:

- `Organization`
- `Project`
- `Group`
- `Role`
- `User`
- `OrganizationUser`
- `OrganizationSSO`
- `ServiceAccount`
- `OAuth2Provider`
- `OAuth2Client`
- `QuotaMetadata`
- `Quota`
- `Allocation`
- `SigningKey`

This is intentionally not "schema only". Types that participate in the generic controller
machinery also implement helper behaviour such as:

- pause semantics
- status condition read/write helpers
- scheme registration
- resource label derivation where the surrounding controller model requires it

The schema/helper mix is by design. The package is part of the common contract that lets
the controller layer in `core` handle resources generically.

## Scoping Model

Kubernetes namespace layout and platform tenancy are separate concerns.

Identity's current external API is a `v1` model that is organization/project scoped in
the API path. That model is still live and production-relevant. In particular, the legacy
Kubernetes service still uses the older nested namespace layout, where organizations and
projects project into managed namespaces. That layout historically solved user-visible name
reuse and gave convenient cascading deletion behaviour.

At the same time, that namespace hierarchy is not the desired long-term architectural
direction for newer services. The direction used by newer services is:

- keep the same CRDs and underlying Kubernetes storage model
- preserve organization/project mappings in labels
- remove organization/project scope from most API paths
- use list filtering for scoped queries
- use direct resource ID addressing for most non-list operations

In other words, the storage model remains largely the same while the external API model
changes from scoped `v1` routing to a flatter `v2` routing model.

## Invariants

- This package is the source of truth for identity's persisted Kubernetes resource shapes.
- The package must remain compatible with the generic controller contracts defined in `core`.
- Kubernetes namespace is an implementation detail of storage and controller behaviour, not
  the complete definition of logical tenancy.
- Organization and project scope are logical properties of resources even when they are also
  reflected in namespace-oriented production behaviour.
- Labels must be applied maximally and transitively so resources carry the ancestry/context
  needed for indexed lookup.
- Labels are part of the storage query model, not optional decoration.
- The `v1` to `v2` API migration depends on those labels already being present on stored
  resources.
- `Role` scope remains split into `global`, `organization`, and `project`.
- `User` lifecycle remains explicit through `active`, `pending`, and `suspended`.
- `SigningKeySpec.PrivateKeys` is ordered newest first, so key rotation semantics depend on
  list order.
- `Group.UserIDs` is compatibility-only and `Group.Subjects` is the forward path for
  membership that may refer to identities outside the local user database. RBAC reads only
  `Group.Subjects`.
- An `OAuth2Provider`'s issuer URL must be unique across all bearer-trusted providers in the
  operator namespace. Duplicate issuers produce undefined dispatch behavior.
- A subject lookup accepts an email subject in either stored case, and an ambiguous fold resolves
  to no record.

## Subject Matching

`NormalizeSubject` gives the canonical form of a subject. Every subject loses surrounding
whitespace. If `net/mail` parses the subject as a bare address, its ASCII letters also fold to lower
case. Other letters keep their case, because Unicode case mapping joins distinct addresses:
`strings.ToLower` maps KELVIN SIGN (U+212A) to `k`. A subject that `net/mail` does not parse as a
bare address keeps its case, because a service user created with `kubectl-unikorn` can be case
sensitive.

`LowersOnlyASCII` states the rule that goes with this fold. It reports whether `strings.ToLower`
changes no rune of a subject other than A to Z. Other systems can lower-case an address with full
Unicode rules. A subject whose lower case differs from its A to Z fold would then not keep its
identity there. The user API refuses such a subject when it creates a User, so it no longer
writes a `User.spec.subject` that holds one. A record written before the refusal can still hold
one. A lower-case non-ASCII letter is not refused. The result follows the Unicode tables of the Go
toolchain. Group subject entries are not checked, because identity compares them in the A to Z
form.

`HasSurroundingSpace` reports whether a subject starts or ends with white space, as
`strings.TrimSpace` defines it. `NormalizeSubject` removes that white space, but other systems can
keep it, so a padded subject would not keep its identity there. A sign-in claim that carries it is
refused, not trimmed: the email claim of a bearer-trusted token in
[`pkg/oauth2/auth0`](../../../oauth2/README.md) and of the id_token at the interactive callback in
[`pkg/oauth2`](../../../oauth2/README.md). A subject that an administrator writes, such as user
create input or a group subject entry, is still trimmed, because the stored form is the plain
address.

The identity writers store a subject in canonical form: user `Create`, the group subject entries
that [`pkg/handler/users`](../../../handler/users/README.md) and
[`pkg/handler/groups`](../../../handler/groups/README.md) write, and the email claim that
[`pkg/oauth2`](../../../oauth2/README.md) puts in a session. A stored `User.spec.subject` or
`GroupSubject.ID` can still be in another form. For example, `kubectl-unikorn` writes a record
directly, and an earlier release stored a subject as given. So every lookup of a stored subject, and
every comparison against one, accepts both forms:

- `MatchSubject` resolves a subject against a list of users. An exact match wins. If no record
  matches exactly, the one record with the same canonical form matches.
- If no record matches exactly and two or more have the same canonical form, `MatchSubject`
  reports the subject as ambiguous. The caller refuses the lookup and does not pick a record.
- An empty subject matches no record.
- `GroupSpec.HasMemberByID` compares both sides in canonical form. The group subject match in
  [`pkg/rbac`](../../../rbac/README.md) calls it, so RBAC and the membership grant gates match in
  one way. An empty subject is a member of no group.

These helpers live here, not in `pkg/userdb`, because `HasMemberByID` needs the canonical form and
`pkg/userdb` imports this package.

## `bearerTrust` and multi-issuer bearer trust

`OAuth2ProviderSpec.BearerTrust` is a CRD-only field. It does not appear on the REST or OpenAPI
surface; there is no API endpoint for managing it. It is an operator trust anchor applied
directly to the cluster by platform operators.

When `BearerTrust` is non-nil on an `OAuth2Provider` in the **identity operator namespace**,
the identity service accepts access tokens from that provider's issuer on all bearer surfaces
(token exchange, `/api/v1/*`, `/oauth2/v2/userinfo`). Providers in organization namespaces are
never trusted for bearer tokens; only the operator namespace is consulted.

The verbatim issuer invariant: the issuer URL stored in `OAuth2ProviderSpec.Issuer` is matched
**verbatim** — both dispatch selection and token verification compare it to the token's `iss` by
exact string equality (OIDC §3.1.3.7), with no normalization. Operators must set `Issuer` to the
exact `iss` their IdP emits (for Auth0, including the trailing slash); a case- or slash-mismatched
value simply never matches and the token is rejected as an untrusted issuer.

`BearerTrustSpec` fields:

- `audience` (required at runtime): the value required in the token's `aud` claim.
- `allowExternalIdentity`: accept subjects with no UNI user record (empty `orgIds`).
- `skipEmailVerification`: skip the `email_verified` check.
- `requireAuthzClaim`: require the `https://unikorn-cloud.org/authz` claim.
- `signingAlgorithms`: permitted JWS algorithms (asymmetric only; defaults to `[RS256]`).
- `groupsClaim`: names the per-issuer token claim that carries IdP group names. The claim value is a
  JSON array of strings, and the validator skips non-string entries. The name must be a namespaced
  URI that contains `://`, so nobody can designate a user-settable bare profile claim (`nickname`,
  `name`) as an authorization source. Validator construction applies the rule at the first token
  dispatched for the issuer, not at object admission. A violation rejects every token from this
  issuer with HTTP 401. The rbac startup advisory also reports violations at boot. Empty means the
  issuer emits no groups, so group-based global role bindings never match tokens from it (fail
  closed). This is the consumer-facing field for the global group role binding mechanism documented
  in [`pkg/rbac/README.md#global-role-bindings`](../../../rbac/README.md#global-role-bindings).

Bearer-trust providers live in the identity release namespace and are not API-managed. The
oauth2providers handler regenerates `spec` with only the issuer, client credentials, and tags on
update, so an API-level update would silently drop `bearerTrust`. This path is unreachable today
only because that handler is scoped to organization namespaces.

The full bearer-trust operator contract is in
[`docs/multi-issuer-token-contract.md`](../../../../docs/multi-issuer-token-contract.md).

## Label Query Model

The package follows the broader platform rule that resource labels should carry the maximum
useful context for indexed lookup. A resource should expose not just its own identity but
also the parent context needed for efficient queries.

Examples:

- a project carries its organization
- higher-level resources in other services may carry organization, project, network, and
  other ancestry as labels

This matters because labels are indexed. They are used as the queriable database surface
for operations such as:

- "give me all projects in an organization"
- "give me all instances on a network"

A missing contextual label is therefore not just untidy metadata. It breaks the query model.

## `OrganizationSSO`

`OrganizationSSO` holds the SSO configuration of an organization. It lives in
the organization namespace, like `OrganizationUser`. Its name is a UUIDv5 of
the organization ID, so an organization has at most one. No controller in this
repository reconciles it. Its status is empty and it implements no status
condition helpers. So its provisioning status reads `provisioned`, or
`deprovisioning` while it carries a deletion timestamp. Only a finalizer that
another party adds can keep it in that state. Deleting the organization
deletes its namespace and the record with it.

Only identity writes the kind, through its API. A CEL rule on the spec refuses
a state other than `none` without a `connectionID`, the same rule that the API
applies.

`sharedWithOrganizationIDs` lists the organizations that may use the
connection of the record. It is the consent of the owner. The list never
holds the organization of the record, and the API refuses such a list with
400. The CRD cannot check that rule, because CEL does not see the
organization of a record.

uni-auth0 is the intended reader. It will read the kind directly from the
Kubernetes API. The platform rule says that a service never reads the CRDs of
another service. This kind is an intended exception to that rule. The
exception covers only this kind. uni-auth0 already reads the `User`,
`Organization` and `OrganizationUser` kinds of identity in the same way. It
holds no identity system account.

A reader of another service decides which organizations a connection serves
only through [`ssoattach.Evaluate`](../../../ssoattach/README.md). It never
evaluates the spec fields for that decision itself.

The spec fields and the state enum (`none`, `trial`, `enabled`, `enforced`)
are a contract with that reader. The provider Pact verification does not cover
that path. When that reader exists, change the fields only by expand, migrate
and contract.

## Caveats

- The package carries a dual reality: it supports current production behaviour used by the
  `v1` scoped API and legacy Kubernetes service, while also supporting the flatter API model
  used by newer service migrations.
- Some fields and helper methods exist partly because of older CD-linked or namespace-hierarchical
  workflows that are still relevant for compatibility.
- `OrganizationStatus.Namespace` and `ProjectStatus.Namespace` remain operationally relevant
  today, but are expected to become redundant as API routing stops depending on organization/project
  path scope.
- `ResourceLabels()` does not mean exactly the same thing for every type. Its usefulness
  depends on how that type participates in the generic controller model and older CD-oriented
  identification behaviour.
- The future API migration does not imply new CRDs. The same stored objects are intended to
  support both API generations.

## Cross-Repo Context

This package builds on shared patterns from `github.com/unikorn-cloud/core/pkg/apis/unikorn/v1alpha1`
for conditions, tags, and generic controller integration. When documenting or evolving this
package, prefer alignment with those shared contracts over service-local reinvention.
