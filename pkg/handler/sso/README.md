# `pkg/handler/sso`

This package manages the SSO configuration of an organization: one `OrganizationSSO`
record per organization.

## Intent

org-service writes the record when an administrator sets up SSO or changes its state,
and reads it when a user joins. From the CRD, uni-auth0 reconciles connections and
auto-membership.

## Routes

All four routes live on `/api/v1/organizations/{organizationID}/sso`. They are
`x-hidden`: they serve org-service, not end users.

| Operation | Success | Errors | Notes |
| --- | --- | --- | --- |
| `GET` | 200 with the record | 401, 403, 404, 500 | 404 means that SSO is not configured. The handler never returns an empty record. |
| `POST` | 201 with the record | 400, 401, 403, 404, 409, 500 | 409 when the record exists. |
| `PUT` | 200 with the record | 400, 401, 403, 404, 409, 500 | The request replaces the full spec: an absent `defaultGroupId` means "no access". 409 when the record changed between the read and the patch of the request. 404 when no record exists, also when a delete lands between the read and the patch. |
| `DELETE` | 200, no body | 401, 403, 404, 500 | Allowed in every state. |

The request carries no version. Two writes that do not overlap in the handler both
succeed, and the later one wins, so the writer orders its own writes.

## What Is Specific Here

### One Record Per Organization

The record name is a UUIDv5 of the organization ID (`sso.Name`). A second create
collides with the first and returns 409. The routes carry no ID segment.

### Unprovisioned Organization

The organization metadata lookup succeeds for an organization whose namespace does not
exist yet. Each handler checks the namespace after the lookup. `GET`, `PUT` and
`DELETE` return 404, because no record can exist. `POST` returns 409 with the
description `organization is not provisioned`.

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
the group depends on the administrator check that org-service runs before it
writes. Identity does not verify that check. The fix for these reads is the
scope splits in
[`docs/platform-reader.md`](../../../docs/platform-reader.md#follow-ups).

The org-service join that adds an SSO user to the default group must use the
same function. The join runs with the authority of org-service, so one rule
makes the write accept exactly the groups that the join can grant.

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
- `GET` also admits a system-account call without impersonation, so the org-service
  join route can read the default group on its own authority.
- Every other caller, a direct user or service account included, gets 403.

A human grant takes effect only inside an impersonated system-account call.

## Audit

Create, update and delete each state a primary decision. The object of that decision is
the record ID (`sso.ID`). So every audit record of one organization's SSO configuration
carries the same resource ID. This includes a refused create and a delete, which has no
body. Get states no primary decision.
The audit record of an impersonated write names both parties.
`actor.subject` is the calling system account. In the intended use, that
account is org-service. `actor.principal` is the principal that the write acts
for, with its subject and type. An admitted write always has type `user`. See
[`pkg/middleware/audit`](../../middleware/audit/README.md).

## Invariants

- At most one record per organization.
- The record is stored as written. Identity does not derive or check the connection
  name, the connection ID or the domains. It stores `verifiedDomains` without
  lower-casing, de-duplication or ordering.
- Deleting the organization deletes its namespace and the record with it.

## Caveats

- A default group deleted after the record was written stays referenced. The org-service
  join route falls back to "no access".
- uni-auth0 observes every delete through its own tracking object: the record carries no
  finalizer.

## Related Documentation

- [`pkg/handler`](../README.md)
- [`pkg/apis/unikorn/v1alpha1`](../../apis/unikorn/v1alpha1/README.md)
- [`pkg/rbac`](../../rbac/README.md)
