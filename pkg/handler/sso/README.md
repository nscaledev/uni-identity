# `pkg/handler/sso`

This package manages the SSO configuration of an organization: one `OrganizationSSO`
record per organization.

## Intent

The intended caller is org-service. It will write the record when an
administrator sets up SSO or changes its state, and read it when a user joins.
The intended reader of the CRD is uni-auth0, which will reconcile connections
and auto-membership from it. Neither the org-service caller nor the uni-auth0
reconciler of the record exists yet.

A user can join through the connection of another owner. Then org-service
will read the record of that owner. A system-account GET gives the reach of
the connection, so org-service will not evaluate the records itself.

## Routes

All four routes live on `/api/v1/organizations/{organizationID}/sso`. They are
`x-hidden`: they serve the intended org-service caller, not end users.

| Operation | Success | Errors | Notes |
| --- | --- | --- | --- |
| `GET` | 200 with the record and its `ETag`. A system-account call with no impersonation also gets `status.connection` (see [Reach Of The Connection](#reach-of-the-connection)) | 400, 401, 403, 404, 500 | 404 when the organization does not exist, is not provisioned or has no record. The handler never returns an empty record. |
| `POST` | 201 with the record and its `ETag` | 400, 401, 403, 404, 409, 500 | 404 when the organization does not exist. 409 when it is not provisioned or a record exists. The request is checked first, so an invalid request gives 400 also when a record exists. |
| `PUT` | 200 with the record and its new `ETag` | 400, 401, 403, 404, 409, 500 | Needs `If-Match`. The request replaces the full spec: an absent `defaultGroupId` means "no access". A request that does not match the schema gets 400 first. The other checks run in this order: 404, then 409 for the tag, then 400 for the semantic checks. |
| `DELETE` | 200, no body | 400, 401, 403, 404, 409, 500 | Needs `If-Match`. Allowed in every state. |

### Versions

The version of the record is its UID and its `metadata.generation`. GET, POST
and PUT give it as an entity tag in the `ETag` header. The tag versions the
spec, not the whole response: the modifier fields of the read metadata can
change while the tag stays. PUT and DELETE must send the tag of their read in
`If-Match`.

- A request with no `If-Match` gets 400 from the router, before the request
  validator runs. The description is the router's generic "invalid path/query
  element" and does not name the header.
- A tag that does not name the stored record gets 409. A weak prefix (`W/`)
  is ignored. `*` names no read, so it also gets 409.
- Every such 409 has the description `sso.ChangedDescription`. It says that
  the record changed since the read.

A change of the spec gives a new generation. A delete and a new create give a
new UID. A change of labels or annotations changes neither, so a label that
another writer sets does not make a later write fail. A PUT keeps such a label
and sets the labels that identity needs again. The record has no description.
A description is an annotation, and the tag does not version annotations. The
write metadata carries only tags.

RFC 9110 gives 412 for a failed precondition, and RFC 6585 gives 428 for a
missing one. These routes give 409 and 400. The platform specification asks
for 409 when a write conflicts with a newer state than the client read.

After the tag check, the PUT patch carries an optimistic lock. The DELETE
carries the UID and the resource version of its read as preconditions. So a
change between the read and the write of one request also gets 409. A delete
in that window gets 404.

### Reach Of The Connection

A system-account GET with no impersonation also returns `status.connection`.
It is the result of [`ssoattach.Evaluate`](../../ssoattach/README.md), with
the organization of the path as the owner. The connection is the
`connectionId` of the record.

An impersonated GET returns the record without `status.connection`. It lists
no records and does not call `Evaluate`. The served IDs are already in
`sharedWithOrganizationIDs` of the record. The reach also tells whether the
record of each of those organizations names the connection, and its state.
The impersonated principal can hold no grant on those organizations.

- `state` is `on` or `off`.
- `organizations` lists each served organization with the state of its own
  record. The owner comes first. The list is empty when the state is `off`.

At each system-account GET, identity lists every `OrganizationSSO` record
through the live client. So the next GET shows a change of a consent list.
The server ClusterRole grants `list` on the kind for this read. POST and PUT
do not return the status.

That GET logs each other organization whose record names the connection with
a state other than `none`. It logs only those that the record of the path does
not list. Such an organization is not served.

The answer is correct only when the organization of the path is the true owner
of the connection. The intended org-service join takes that owner from the
metadata of the connection. A system account reads the reach on its own
authority, as it reads the default group.

A 404 on the path of the owner means that the owner has no record. The
connection is then off for every organization.

## What Is Specific Here

### One Record Per Organization

The record name is a UUIDv5 of the organization ID (`sso.Name`). A second create
collides with the first and returns 409. The routes carry no ID segment.

### Unprovisioned Organization

The organization metadata lookup succeeds for an organization whose namespace
does not exist yet. Each handler checks the namespace after the lookup. `GET`,
`PUT` and `DELETE` return 404, because no record can exist. `POST` returns 409
with the description `organization is not provisioned`.

These answers need a call that reaches the handler. An impersonated call
whose user has no global role binding fails earlier, in the ACL build. That
build fails and returns 500.

### Semantic Validation

Create and update validate the full requested spec and refuse with 400:

- The state is `trial`, `enabled` or `enforced` and `connectionId` is absent or empty.
- `defaultGroupId` names a group that is not in the organization, or that fails
  the default-group rule. Every such case, a role that does not resolve
  included, returns the same `invalid_request` description
  (`sso.InvalidDefaultGroupDescription`). It states the rule and never the
  roles or permissions of the group. So the answer does not tell a caller
  without read on `identity:groups` which condition failed, or the roles or
  permissions of the group. The cause (`ErrGroupNotFound`, `ErrRoleUnresolved`
  or `ErrRoleNotReadOnly`) goes only to the server log.
- `sharedWithOrganizationIDs` holds the organization of the record. The
  description is `sso.OwnOrganizationSharedDescription`.
- `sharedWithOrganizationIDs` holds one organization twice. The description
  is `sso.DuplicateSharedDescription`. The request validator refuses two equal
  strings first. The handler also refuses two spellings of one ID.

A PUT runs these checks after the record read and the tag check. So a PUT to
an organization with no record gets 404, also when these checks fail. A body
that does not match the schema gets 400 from the request validator first. The
CRD has the same `connectionID` rule as a CEL validation. So a direct write to
the Kubernetes API cannot store a record that breaks that rule. The CRD does
not check the default group.

### Default-Group Rule

A default group may only read. For each role of the group, every entry of the
organization-scope map and of the project-scope map, on every service, may list
only `read`. Group membership confers both maps and never the global one, so
the global map is not checked. A role that does not resolve refuses the write,
because its authority cannot be checked. `ValidateDefaultGroupRoles` is the
pure rule, and this section is its one statement. Against the seeded roles it
accepts `reader` and `auditor`. It refuses `user`, `project-administrator` and
`administrator`, which write on identity, region, storage, Kubernetes or
compute. It also refuses the org-service owner role `public-administrator`,
which writes `identity:serviceaccounts`.

The rule is a ceiling on what a default group grants, not a check of the
writer's authority. A read-only role can still carry credential- or
control-equivalent reads. `reader` and `auditor` pass the rule, and every SSO
user who joins the group gets their reads. `auditor` gives the kubeconfigs
(`kubernetes:clusters` read) and the SSH private keys (`compute:instances`
read) of the whole organization. `compute:instances` read also opens console
sessions and starts, stops and reboots instances. `reader` gives the same
access only in the projects linked to the group. Whether the writer may grant
the group depends on the administrator check that the writer runs before it
writes. Identity does not verify that check. The fix for these reads is the
scope splits in
[`docs/platform-reader.md`](../../../docs/platform-reader.md#follow-ups).

The intended org-service join, which adds an SSO user to the default group,
must use the same function. That join will run with the authority of
org-service. So one rule makes the write accept exactly the groups that the
join can grant.

The rule runs only when the SSO record is written. Identity does not check a later role
change on the default group, and does not re-validate on read.

## Trust Boundary

The scope is `identity:organizations/sso` with `read`, `create`, `update` and `delete`.
Scope matching is exact, so `identity:organizations` never covers it. No seeded role
holds it. See [`pkg/rbac`](../../rbac/README.md).

The caller guard (`AllowCaller`) runs after the scope check and before any lookup:

- Every route admits only a system account whose role holds the scope. The
  scope check enforces the role, and the guard enforces the account class.
  The intended caller is org-service, but any system account whose role holds
  the scope passes.
- `POST`, `PUT` and `DELETE` also need `X-Impersonate: true` and a principal
  of type `user` with an actor. An impersonated service-account principal gets
  403. Identity builds the ACL of that call as the intersection of the user's
  ACL and the global grants of the system account role. The user and that role
  must both hold the scope.
- `GET` also admits a system-account call without impersonation, so the
  intended org-service join can read the default group on its own authority.
- An impersonated `GET` returns the record without `status.connection`. Its
  scope check looks at the organization of the path only. The reach would
  show the record state of other organizations, on which the impersonated
  principal can hold no grant. Only a system-account `GET` with no
  impersonation carries the reach.
- Every other caller, a direct user or service account included, gets 403.

A human grant takes effect only inside an impersonated system-account call.

## Audit

Create, update and delete each state a primary decision. The object of that decision is
the record ID (`sso.ID`). So every audit record of one organization's SSO configuration
carries the same resource ID. This includes a refused create and a delete, which has no
body. Get states no primary decision. For an impersonated write, the audit actor is the
calling system account. In the intended use, that account is org-service.

The resource ID holds for each request that reaches the handler. A request
that the router or the request validator refuses never reaches the handler. Its audit record
carries no resource ID. An example is a PUT with no `If-Match`.

## Invariants

- At most one record per organization.
- The record is stored as written. Identity does not derive the connection
  name or the connection ID, and does not check them against Auth0.
- Deleting the organization deletes its namespace and the record with it.

## Caveats

- A default group deleted after the record was written stays referenced. The
  intended org-service join falls back to "no access".
- The record carries no finalizer. A reader that must act on a delete needs
  its own tracking object.

## Related Documentation

- [`pkg/handler`](../README.md)
- [`pkg/apis/unikorn/v1alpha1`](../../apis/unikorn/v1alpha1/README.md)
- [`pkg/rbac`](../../rbac/README.md)
