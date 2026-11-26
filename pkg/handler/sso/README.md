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
- `defaultGroupId` names a group that does not exist in the organization.
- `defaultGroupId` names a group that fails the default-group rule.

### Default-Group Rule

A default group must not grant a role that can change the organization. For each role
of the group, every `identity:` entry of the organization-scope map and of the
project-scope map may list only `read`. Group membership confers both maps and never
the global one. A role that does not resolve refuses the write with 400, because its
authority cannot be checked. `ValidateDefaultGroupRoles` is the pure rule. Against the
seeded roles it refuses `administrator` and accepts `user`, `reader` and `auditor`. It
also refuses the org-service owner role `public-administrator`, which writes
`identity:serviceaccounts`.

The rule runs only when the SSO record is written. Identity does not check a later role
change on the default group, and does not re-validate on read.

## Trust Boundary

The scope is `identity:organizations/sso` with `read`, `create`, `update` and `delete`.
Scope matching is exact, so `identity:organizations` never covers it. No seeded role
holds it. See [`pkg/rbac`](../../rbac/README.md).

The caller guard (`AllowCaller`) runs after the scope check and before any lookup:

- `POST`, `PUT` and `DELETE` admit only a system-account call with `X-Impersonate: true`
  and a principal actor. Identity builds the ACL of that call as the intersection of the
  user's ACL and the global grants of the service role. The user and the org-service
  role must both hold the scope.
- `GET` also admits a system-account call without impersonation, so the org-service
  join route can read the default group on its own authority.
- Every other caller, a direct user or service account included, gets 403.

A human grant takes effect only inside an impersonated org-service call.

## Audit

Create, update and delete each state a primary decision. The object of that decision is
the record ID (`sso.ID`). So every audit record of one organization's SSO configuration
carries the same resource ID. This includes a refused create and a delete, which has no
body. Get states no primary decision. For an impersonated write, the audit actor is the
org-service system account.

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
