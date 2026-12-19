# `pkg/handler`

This package is the API application layer for identity.

## Intent

The handler layer sits below middleware and above the persisted Kubernetes resources.

It is where the identity API turns:

- authenticated and authorized request context
- OpenAPI request/response models
- persisted CRD-backed storage
- service build metadata

into resource-specific behaviour.

At the top level, [`handler.go`](./handler.go) is mostly transport glue: it performs the final
handler-level RBAC checks, reads request bodies, delegates to resource-specific clients, and
normalizes response/error handling. The real package behaviour lives in the per-resource handler
clients beneath it.

`GET /api/version` is the exception to the resource-client pattern. It is an authenticated
service metadata endpoint that returns the running identity binary name and build version, sets
`Cache-Control: no-cache`, and does not read or mutate persisted identity resources.

## Shared Handler Model

Most handler clients are expected to follow the same broad pattern:

1. resolve scope
2. load current state where mutation is involved
3. convert user-facing request shape into required stored shape
4. merge system-owned metadata and derived context
5. write back with conflict detection
6. convert stored state back into user-facing read models

This is not a blind REST-to-CRD translation layer. The handler layer is allowed to enforce local
application invariants, reconcile related state, and reject requests that would create obviously
broken cross-resource relationships.

## Conventions

### Read / Modify / Write

Mutable API operations are intended to follow an explicit read/modify/write model.

That means the handler does not treat the request body as a full authoritative replacement for the
stored object. Instead it:

- reads the current object
- computes the desired user-controlled changes
- preserves or re-applies system-owned metadata and derived state
- writes the result back with concurrency protection

That final write step is a semantic requirement, not a preference for one Kubernetes client method
over another. A full `Update()` and an optimistic-locking `Patch()` are both valid so long as the
operation preserves the read/modify/write conflict-detection model.

This is the main reason many clients have both `generate(...)` and update-specific merge logic.

### Read Shapes Should Inform Write Shapes

The API is intended to make read/modify/write practical for clients too.

Where possible, read models should be close enough to update models that a caller can:

- read an object
- change the fields they control
- send it back as an update

System-owned or derived fields may be separated, but the user-controlled structure should stay
duck-typable across read and write forms where practical.

### Scope First, Storage Second

Handler clients generally resolve logical scope before touching storage.

Examples:

- organizations resolve visible tenancy roots
- organization-scoped clients resolve the parent organization and its current namespace
- project-scoped clients resolve the project namespace before reading or writing child resources

That keeps the user-facing scope model separate from raw Kubernetes access.

### Conversion Boundary

Handlers are responsible for the explicit boundary between:

- OpenAPI request/response types
- stored CRD resource shapes

This is why most clients have `convert(...)`, `convertList(...)`, and `generate(...)` helpers. The
external API model and the persisted storage model are related, but they are not the same thing.

### Shared Metadata Discipline

Handlers use the shared conversion and identity metadata helpers from `core` and local
`pkg/handler/common` rather than inventing per-client metadata rules.

That includes:

- resource naming and scoped metadata generation
- organization/project labels
- creator/modifier identity metadata
- metadata merge behaviour during updates

### Quota Normalisation

`common.Normalise` builds a quota list from a stored or virtual Quota and the metadata. It does
not write to either input. `GetQuota` and the organization list both use it. A repeated stored
kind resolves to its last entry, as allocation admission reads it. `pkg/handler/common` has no
README, so this section holds that contract.

### Organization List Extras

`GET /api/v1/organizations` accepts a repeated `include` query parameter (`quotas`,
`projectsCount`). `organization_includes.go` fills the extras after conversion. The code is in
this package because `quotas` and `projects` import `organizations`. An import in the other
direction would create an import cycle.

The organization list itself, both its global and its membership branch, reads the read cache;
see [`pkg/handler/organizations`](organizations/README.md). Every other handler reads through the
direct client, so a resource API reads its own writes. There are two
exceptions. The first is member `User`s. A group save finds the member `User`s
in the read cache through `userdb`. The organization user list reads the
member `User`s by name from the read cache. Each of these two reads makes one
live `Get` on a miss. Each of these two reads also reads the organization's
`OrganizationUser`s live, once (see [`pkg/handler/groups`](groups/README.md)
and [`pkg/handler/users`](users/README.md)). The second exception is the SSO
join route. This route reads a `User` through the cache with
`common.GetUserBySubject`, with one live `Get` on a miss (see
[`pkg/handler/sso`](sso/README.md)).

The step reads without a selector. The Quota, Allocation and Project lists come from the read
cache with `UnsafeDisableDeepCopy`, because a direct read of every object of a kind on each
request loads the API server. QuotaMetadata is small and is read directly:

- Quota and Allocation, in all namespaces, when `include` names `quotas`.
- QuotaMetadata, from the identity namespace, when `include` names `quotas`.
- Project, in all namespaces, when `include` names `projectsCount`.

The step groups the objects by the organization label. The cached objects come without a copy
and are read-only. Read quantities only with `Value()`, because `String()` and `AsDec()` write a
cache into the receiver. The extras can briefly lag a write, but the ACL in the request context,
not the cache, decides which rows get them.

Not served from the cache: `common.GetQuota` and `common.GetAllocations` run on the live client
(every `common.New` caller passes the live client). Each is one label-selected List across all
namespaces, answered by the API server, so it costs one API call per request and no walk of the
cache. They are not on the per-request token or ACL path.

A field is present only when `include` names it and the ACL in the request context lets the
caller see it. A fault in the quota data of one organization, such as two Quota objects or a nil
quantity, sets `quotasError` on that row. The handler logs the fault with the organization ID. A
QuotaMetadata object without a default fails the request.

### Bad-Path Taxonomy

The handler layer should be secure by default when surfacing bad-path behaviour.

The status-code taxonomy is expected to follow these broad rules:

- `400`: the request shape or protocol-level structure is wrong
- `422`: the request is structurally valid but semantically wrong for the domain model
- `401`: authentication failed
- `403`: the caller is authenticated but not allowed to perform the operation
- `404`: the addressed resource is absent from the visible model
- `409`: the request is valid but conflicts with current state, including lost-update and
  uniqueness conflicts
- `5XX`: the fault is on the server side and the client cannot reasonably fix it

The disclosure model matters as much as the status code:

- `4XX` responses should be useful enough for honest clients to recover
- `5XX` responses should make it clear the problem is ours, not the caller's
- `403`, `404`, and some `422` paths must be careful not to reveal policy structure, tenant
  layout, or resource existence unnecessarily
- status-code, body, header, redirect, and timing differences can all become attacker-visible
  discrepancy factors

So this layer should prefer secure-by-default concealment where more specific error detail would
turn the API into an enumeration or policy oracle.

## Cross-Resource Consistency

Many handler clients do more than mutate one object.

Examples include:

- `users`, which coordinate global users, organization users, and groups
- `serviceaccounts`, which coordinate service accounts, groups, and token lifecycle
- `groups`, which coordinate members, roles, and project references
- `quotas` and `allocations`, which together implement a small accounting subsystem

So a recurring responsibility of the handler layer is manual cross-resource consistency
maintenance.

Allocation admission and quota updates are a shared critical section. They use a per-organization
Lease in the identity namespace, with a three-second duration and a one-second write margin. A
request that cannot acquire the Lease before its context ends receives HTTP 409 and can retry, as
does a holder whose read or write is cut off by its bounded context; any other failure keeps its
own status. A call the Kubernetes client's rate limiter refuses because it could not start before
the deadline gets the same 409, however the caller wrapped it. Contenders back off between
attempts, from 50 ms up to 400 ms with jitter, because all organizations' Lease calls on a replica
share one client rate limiter. The server's request deadline makes that 409 arrive before the write
timeout. The service deletes a held Lease after either path completes, unless the write itself was
cut off and may still commit; then, as after a crash, a contender waits one full unchanged Lease
duration before takeover. A write the rate limiter refused was never sent, so its Lease is deleted
at once. The read/check/write path uses the direct client.
Lease acquisitions, critical sections and releases are counted by outcome; see
[`docs/observability.md`](../../docs/observability.md).

## Shared Caveat: Atomicity

This layer is built on Kubernetes objects, not an ACID database.

That has an important consequence: many handler-level invariants are only enforceable on a
best-effort basis.

Across the package, the common limitations are:

- multi-object updates are not truly transactional
- referential integrity is maintained in application logic rather than by the backing store
- partial failure can leave consistency gaps that later reconciliation or follow-up writes must
  repair

This is a systemic property of the storage model, not just an isolated flaw in one client.

Authorization is deliberately kept out of that gap on the paths that write group membership and on
the project update that changes group links. `users`, `serviceaccounts` and `groups` settle every
grant a request makes before the request writes anything, so a refusal applies none of it.
`projects` runs its group link guard before it writes anything. What can still leave a partial
write is infrastructure failure partway through, which is the limitation above and not an
authorization one. See [`users`](./users/README.md),
[`serviceaccounts`](./serviceaccounts/README.md) and [`projects`](./projects/README.md).

The SSO join is one more membership write that settles its grant first. It
settles the default-group rule before its first write. Its writes have no
transaction. See [`sso`](./sso/README.md).

## Package Map

- [`organizations`](./organizations/README.md): tenancy-root visibility and current `v1`
  namespace handoff
- `organization_includes.go`: `include` extras (quotas, project count) for the organization list
- [`roles`](./roles/README.md): filtered user-facing role catalogue
- [`users`](./users/README.md): global identity plus organization membership
- [`serviceaccounts`](./serviceaccounts/README.md): organization-local non-human identities with
  token rotation
- [`groups`](./groups/README.md): primary local delegation unit
- [`projects`](./projects/README.md): project-scoped selection of delegation units, with a guard
  on changes to the group links
- [`oauth2providers`](./oauth2providers/README.md): organization-scoped upstream provider
  configuration for the built-in auth flow
- [`sso`](./sso/README.md): organization SSO configuration, open only to a
  system account whose role holds the SSO scope. The record writes need an
  impersonated user. The join, `POST .../sso/join`, is the exception and passes
  on the authority of the system account
- [`quotas`](./quotas/README.md): organization-wide capacity contract
- [`allocations`](./allocations/README.md): consumption ledger checked against quotas
- `GET /api/version`: authenticated deployment metadata for clients and CI gates that need to
  identify the exact identity server build

## Related Documentation

- [`pkg/middleware`](../middleware/README.md), which establishes the trusted request context that
  handlers consume
- [`core/pkg/server`](https://github.com/nscaledev/uni-core/blob/main/pkg/server/README.md), which documents the generic server
  and request-processing foundation beneath identity's service-specific handler layer
- [`core/pkg/server/conversion`](https://github.com/nscaledev/uni-core/blob/main/pkg/server/conversion/README.md), which provides
  shared metadata and API/storage conversion helpers used heavily here
- [`pkg/apis/unikorn/v1alpha1`](../apis/unikorn/v1alpha1/README.md), which defines the persisted
  resource contract the handlers read and write
