# `pkg/handler/sso`

This package manages the SSO configuration of an organization: one `OrganizationSSO`
record per organization.

## Intent

org-service writes the record when an administrator sets up SSO or changes
its state. A person can log in through the SSO connection for the first time.
Then org-service calls the join route, and identity reads the record and adds
the person. From the CRD, uni-auth0 reconciles connections and auto-membership.

## Routes

The four record routes live on
`/api/v1/organizations/{organizationID}/sso`. They are `x-hidden`: they serve
org-service, not end users. The join is a fifth route, described below.

| Operation | Success | Errors | Notes |
| --- | --- | --- | --- |
| `GET` | 200 with the record | 401, 403, 404, 500 | 404 means that SSO is not configured. The handler never returns an empty record. |
| `POST` | 201 with the record | 400, 401, 403, 404, 409, 500 | 409 when the record exists. |
| `PUT` | 200 with the record | 400, 401, 403, 404, 409, 500 | The request replaces the full spec: an absent `defaultGroupId` means "no access". 409 when the record changed between the read and the patch of the request. 404 when no record exists, also when a delete lands between the read and the patch. |
| `DELETE` | 200, no body | 401, 403, 404, 500 | Allowed in every state. |
| `POST` on `/sso/join` | 201 with the new member, 200 with a member | 400, 401, 403, 404, 409, 422, 500 | The join, a fifth route. See [Join](#join). |

The request carries no version. Two writes that do not overlap in the handler both
succeed, and the later one wins, so the writer orders its own writes.

### Join

`POST /api/v1/organizations/{organizationID}/sso/join` adds a person who logs
in through SSO for the first time. It is `x-hidden`, like the record routes.

The request body has one field, `subject`: the email address of the person.
The join puts the person in the default group of the record and in no other
group. The call carries no version and no group list.

The answers are:

- 201 with the member: this request made the person a member.
- 200 with the member: the person is a member already. Nothing changes.
  Another request that wins a race for the same person also gives 200, from
  a fresh read.
- 400: the body is not valid, or the subject check fails. A system call with
  no `X-Principal` header, and a call with the impersonation signal and no
  actor, also get 400, from the request middleware.
- 401: the credentials are missing or not valid.
- 403: the scope check fails, the caller is not a system account, or the call
  carries an impersonation signal. A caller that is not a system account gets
  the description "the SSO API admits only a system account whose role holds
  the SSO scope". The scope check runs first. A caller without the scope gets
  the answer of that check, not this description.
- 404: the organization does not exist, has no namespace yet, or has no SSO
  record.
- 409: the description is "a group of the organization changed during the
  join: send the join again".
- 422: the description is "the organization has no default group that the join
  can grant". Every refusal of the default-group rule gives this one answer.
- 500: a read or a write failed, or the subject matches more than one `User`.

The join runs these steps in order. A refusal ends the join with no write.

1. The scope check: `create` on `identity:organizations/sso`.
2. The caller guard: a system account with no impersonation signal.
3. The subject check, which folds the subject.
4. The organization: 404 when it is missing or has no namespace. This runs
   before any read of groups.
5. The record: 404 when none exists.
6. One live list of the groups of the organization.
7. The member check. It reads the `User` from the cache, then makes one live
   `Get`. Only `userdb.ErrUserNotFound` is a miss. An `OrganizationUser` in
   any state makes a member. A member gets 200 and no write.
8. The default group of the record, and the default-group rule on the roles
   of the listed group object. Every refusal is the one 422.
9. The writes. A `User` is created when none exists. The person gets both
   halves of the membership in the default group, with a patch that is always
   sent and locked on the listed group. The person leaves every other group.
   The `OrganizationUser` is created last. When that create finds the record
   already there, the join answers 200 from a fresh read.

The join does not read the state or the connection of the record.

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

The rule runs at the record write, which gives 400, and at the join, which
gives 422. Both use the same role resolution and the same function. The join
checks the live roles of the default group. So the write accepts exactly the
groups that the join can grant.

Each person that the join adds gets the reads of the default group. This
includes the credential-bearing reads above.

When a role of the default group changes later, identity does not re-check
the group for the members that a join added. Identity does not re-validate on
read.

## Trust Boundary

The scope is `identity:organizations/sso` with `read`, `create`, `update` and `delete`.
Scope matching is exact, so `identity:organizations` never covers it. No seeded role
holds it. See [`pkg/rbac`](../../rbac/README.md).

Each route has a caller guard. `AllowCaller` guards the record routes, and
`AllowJoinCaller` guards the join. A guard runs after the scope check and
before any lookup:

- Every route admits only a system account whose role holds the scope. The
  scope check enforces the role, and the guard enforces the account class.
  The intended caller is org-service, but any system account whose role holds
  the scope passes.
- The record writes (`POST`, `PUT` and `DELETE` on `/sso`) also need
  `X-Impersonate: true` and a principal
  of type `user` with an actor. An impersonated service-account principal gets
  403. Identity builds the ACL of that call as the intersection of the user's
  ACL and the global grants of the system account role. The user and that role
  must both hold the scope.
- `GET` admits a system account on its own authority. The join reads the
  record inside identity.
- The join is the one SSO write with no impersonation. It uses its own guard,
  `AllowJoinCaller`, at the same point. The call carries `X-Principal`,
  because the request middleware requires it of a system call. It carries no
  impersonation signal, and a call with the signal gets 403. So that principal
  gives no authority. It only names the creator principal of the records that
  the join writes. The join keeps apart the three roles of
  [delegated identity](../../README.md#delegated-identity): who authenticated,
  who the work is for, and the effective authority. The system account
  authenticates. The call has no delegated principal, so the intersection of
  service authority and principal authority does not apply. The person is the
  object of the write and has no ACL in the organization. The effective
  authority is the calling service, and the default-group rule bounds the
  grant. The authority to grant the group rests on the administrator check
  that org-service runs at the record write. Identity does not verify that
  check.
- Every other caller, a direct user or service account included, gets 403.

A human grant takes effect only inside an impersonated system-account call.

## Audit

Create, update and delete each state a primary decision. The object of that decision is
the record ID (`sso.ID`). So every audit record of one organization's SSO configuration
carries the same resource ID. This includes a refused create and a delete, which has no
body. Get states no primary decision. For an impersonated write, the audit actor is the
calling system account. In the intended use, that account is org-service.

A join states a primary decision with the action `join` and the object
`sso.ID`. After the subject check, the audit record gets the folded subject as
its name. Each join writes one audit record with its status. This includes the
join of a member, which answers 200. A join has no impersonated principal, so
the actor of its record is the calling system account only.

## Invariants

- At most one record per organization.
- The record is stored as written. Identity does not derive or check the connection
  name, the connection ID or the domains. It stores `verifiedDomains` without
  lower-casing, de-duplication or ordering.
- Deleting the organization deletes its namespace and the record with it.

## Caveats

- A default group deleted after the record was written stays referenced. The
  join answers 422 for such a record and grants nothing.
- uni-auth0 observes every delete through its own tracking object: the record carries no
  finalizer.

### Join Limits

- The route does not decide which organizations a connection serves.
  org-service owns that decision and sends the join.
- Identity serves the join in every state of the record. A state change
  between the read of org-service and the join does not stop the grant.
- The join does not retry a conflict. The caller sends the join again.
- The lock covers the group object, not its roles. A role that changes after
  the rule ran can still reach the new member.
- The join has no lock on the SSO record. A change of the default group of
  the record after the join reads it can still grant the earlier group. That
  group passed the default-group rule at the join.
- A concurrent request of the users or groups route can change a group after
  the list. The join patches the default group. The join also patches each
  other group that holds the subject or the user ID of the person. That
  patch removes the subject and the user ID. A change to any of these
  groups, or a delete of one of these groups, gives 409. The join then
  writes nothing more. A change to a group that the join does not patch does
  not stop the join. The join cannot stop a change after its patch. So the
  status and the group IDs of the join answer can be wrong for this person.
- Concurrent first joins into one organization patch the one default group.
  Each request that loses the lock gets 409.
- Each join lists the groups of the organization. Its cost grows with the
  members of the default group.
- An `OrganizationUser` in state pending is a member. The join answers 200
  and does not change its state.
- A deleted member joins again. An administrator suspends a member to keep an
  SSO user out.
- The join never changes the state of an existing global `User`.
- A subject that matches more than one `User` gets 500 at each join. An
  operator must remove the extra `User`.
- Only the cache finds a `User` with a random name from an older release.
  When the cache lags, the join misses it and creates a second `User`. The
  join then removes the other groups of the member in this organization.
  Login resolves the new `User`, so the other memberships of the person stop
  working.
- After a 201, the organizations of a token lag the watch of the cache. An
  ACL that identity cached for the person before the join lags up to
  `--acl-cache-timeout` more.
- Every member that the join adds goes into the one default group. A group
  stores a subject entry and a user ID for each member. The entry holds the
  folded address twice and the issuer URL, and the user ID is a UUID. So the
  group grows with each join. The API server refuses an object above its size
  limit, which is 1.5 MiB in etcd by default. When the default group reaches
  that limit, each first join answers 500.

A join can fail between the patch of the default group and the create of the
`OrganizationUser`. The group then keeps a subject entry and a user ID for a
person with no record. The group `GET` returns that user ID. A group `PUT`
that sends this member again gets 400. This lasts until a later join
succeeds.

That leftover entry grants nothing through tokens. Tokens read organizations
from active `OrganizationUser` records only. An impersonated call takes its
organization list from the `X-Principal` header of the system account
(`getSystemAccountACL` in [`pkg/rbac`](../../rbac/rbac.go)). An impersonated
call cannot use the entry while system accounts send true organization IDs.
This is existing trust in system accounts, not new access.

## Related Documentation

- [`pkg/handler`](../README.md)
- [`pkg/apis/unikorn/v1alpha1`](../../apis/unikorn/v1alpha1/README.md)
- [`pkg/rbac`](../../rbac/README.md)
- [`pkg/handler/users`](../users/README.md)
