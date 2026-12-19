# `pkg/handler/groups`

This package manages the primary local delegation unit inside an organization.

## Intent

Groups are the main attachment point between identities and authority.

They answer three related questions:

- which users are members of the group
- which service accounts are members of the group
- which roles those members inherit through the group

Projects then refer to groups rather than directly to users or roles, so this package sits at the
center of organization-local delegation.

## What Is Specific Here

### Primary Binding Layer For Local Authority

This client is where organization membership turns into inherited permissions.

Users and service accounts do not receive roles directly through this handler layer. Instead, they
become members of groups, and groups carry the `RoleIDs` that define the granted authority.

That makes groups the main local delegation unit for both human and non-human actors.

### Compatibility Bridge Between `UserIDs` And `Subjects`

The package still supports both:

- legacy `UserIDs`, which refer to `OrganizationUser` records
- newer `Subjects`, which can refer to local or external identities

When a request uses one of those representations, the client populates the other where possible so
old and new clients can coexist during the migration period. `pkg/rbac` reads only `Subjects`, so a
member that is stored only in `UserIDs` holds none of the group's roles.

This compatibility behaviour is one of the main reasons the package is more than simple CRUD.

### Subject Matching

A group write folds the `id` and the `email` of each subject entry to canonical form before it
removes duplicates, so two spellings of one address give one entry. An entry derived from a user ID
carries the canonical form of the stored subject. To fill in the `UserIDs` counterpart,
`resolveUser` finds the `User` for each subject at this deployment's issuer with
`userdb.GetUser`, which reads the informer cache by name, then by index, and resolves through
[`MatchSubject`](../../apis/unikorn/v1alpha1/README.md#subject-matching), so a user stored in
another case still resolves. A save makes no live `User` `List`; the lookups are cache index reads.

On a cache miss (`userdb.ErrUserNotFound`) the client makes one live `Get` at the deterministic name
a `User` created through the API has, so a user invited a moment ago on another replica is found before the watch
catches up. The record found must carry the same subject, or the write fails with a consistency
error. A miss there too is a 400, "user with subject X does not exist". A subject that folds onto two
or more users and matches none exactly, or two legacy records with the same exact subject, is a 500.
Any other lookup error, such as a subject label or a deterministic name that names another subject,
is also a 500.

Membership is decided live. After every subject is resolved, one live `List` of the organization's
`OrganizationUser`s, grouped by user label, gives each member's organization user. No `List` is made
when no subject is at this issuer, and a bad subject is refused before it. A user with none is a 400,
"not a member of this organization"; a user with more than one is a 500. A cached `User` name always
means the same person (see the userdb README's "Readers"), so a stale cache can miss a user but never
name the wrong one, unless a `User` is deleted or edited outside the API. The cached `User` only
supplies the key used to find the `OrganizationUser`, which is read live and decides membership.

### Role Assignment Guard Rails

Group role assignment is where the handler layer turns the deeper RBAC security model into a
concrete write-time check.

When roles are attached to a group, this client:

- verifies the role exists
- rejects protected roles, whether newly added or already on the group
- rejects newly added roles the caller is not permitted to grant in that organization

The grant check on addition applies only to the delta: roles already on the group before the write
are not re-checked, so a caller can resend that group's existing role list without the write being
refused. A role being added is always grant-checked, on both create and update; create has no prior
state, so every role in the request counts as an addition. A refused grant names the role so the
caller knows which one to remove or delegate.

Removals are not gated. Dropping a role confers nothing on anybody, and group DELETE is an
unguarded revocation path anyway, so a removal guard would only move authority checks onto a path
that cannot escalate. Gating removals would also create a stuck state: a role whose permissions
nobody holds — a decommissioned service's role, say — could then never be removed from a group
through the API, which is the same class of stuck group this delta check exists to fix. The
consequence is that a client which omits a role from an update revokes it; a client editing a group
should round-trip the role list it read (`GET /roles` returns every non-protected role, including
ungrantable ones, exactly so that clients can do this).

So group writes are also authority-delegation checks.

### Membership Guard Rails

Adding a member to a group hands that member every role the group carries, so it is a grant like
any other and has to trace to a holder. A write that puts a user, subject, or service account on a
group is refused unless the caller could grant each of the group's roles themselves. The roles
checked are the ones the group carries after the write, since that is what the new member inherits.
A refusal names the role.

Membership is compared the way `pkg/rbac` resolves it, not by the stored record. RBAC's
`groupSubjectFilter` matches a subject by `id` alone and deliberately ignores the recorded
`issuer` — subjects written before issuers were captured carry an empty one and must still
resolve — so the gate matches by `id` too (`HasMemberByID`). `email` is display data that different
writers populate from different sources and takes no part either. Only `Subjects` counts as
already-a-member, because `pkg/rbac` reads only `Subjects`. A member stored as a subject and re-sent
as a `userID` gains nothing, so the write is not an addition. This includes a member stored as a
legacy empty-issuer subject: the re-send derives a subject at this deployment's issuer, but it names
the same principal. A member stored only in `UserIDs` holds nothing. Writing its subject confers the
group's roles for the first time, so the gate checks it as an addition.

The issuer takes no part in that gate, on any path — it is the ID-only question above, wherever the
write arrives. The one place it still matters is *storing* the request's subjects here: this client
deduplicates them issuer-qualified, so a record the caller explicitly sent at a new issuer is kept
as a distinct stored fact. Every comparison that asks whether a principal is already a member — this
gate, and the users and service-account write paths — matches by ID. See the matching notes in
[`pkg/handler/users`](../users/README.md).

A group with no roles confers nothing, so membership in it is not a grant and nothing blocks the
addition. A role reference that no longer resolves is the opposite case and does block it — see
Decommissioning A Service's Roles below for why that direction is not symmetric with removal.

Create needs no separate membership check. Every role on a new group counts as an addition and is
already grant-checked, so the creator holds everything the new group confers.

The gate applies to every membership write except the SSO join. It does not
stop at this client.
[`pkg/handler/users`](../users/README.md) and
[`pkg/handler/serviceaccounts`](../serviceaccounts/README.md) reconcile a requested `groupIDs` list
into group membership and run the same check, from `pkg/handler/common`, on the branch that adds.
Those two paths settle every grant in a request before it writes anything, so a refusal there
applies none of the write; this client checks after building the required group but before the
single patch that stores it, which comes to the same thing.

The SSO join is the one membership write that does not call
`common.AllowGroupMembershipAddition`. The caller of the join is a service,
and the person that the join adds has no ACL in the organization. The gate
would test the authority of the calling service, not of an administrator of
the organization. The default-group rule of
[`pkg/handler/sso`](../sso/README.md#default-group-rule) bounds the grant
instead. The join and `resolveUser` share one lookup of a `User` by subject:
`common.GetUserBySubject`.

Removals are ungated. Taking a member out of a group takes authority away rather than handing it
out, so a caller who could not add a member to a group may still remove one. Deleting a user or
service account strips its memberships as cleanup, and is likewise ungated. Group DELETE takes the
whole group away and is unguarded for the same reason.

### Decommissioning A Service's Roles

Retiring a service that contributed roles (third-party or internal) has an order dependency.

Strip the service's roles from every group first, then delete its `Role` CRs — not the other way
round. Deleting a `Role` CR while groups still reference it breaks ACL computation for every member
of those groups: `pkg/rbac/rbac.go` returns a consistency error for the dangling reference, failing
closed. The correct order avoids exactly that window.

If a `Role` CR is deleted while still referenced, cleanup is still possible: any group-update
holder whose own membership does not include the broken group can drop the dangling reference. (A
member of the affected group cannot perform the repair through the API at all — their own ACL build
fails closed on the dangling reference — so if an organization's only admins sit in that group,
repair falls back to direct CR access.)

Adding a member to a group carrying a dangling reference is refused, and the refusal names the
unresolvable role ID. The two directions are deliberately asymmetric, and the reason is that role
IDs are not random: a role ID is derived from the role name, so deleting a `Role` CR and re-applying
it later brings back the *same* ID, which immediately re-binds to every group that still references
it. Anyone added to the group during that window silently acquires the role when it returns, without
a grant check ever having run — and for a service account, that authority rides a long-lived token.
Skipping an unresolvable role therefore errs towards less authority on a removal and towards more on
an addition, so only the removal side is safe to skip. Refusing additions also matches what
`pkg/rbac` already does with the same reference: it fails closed.

A side effect worth naming: because ACL construction fails closed, adding someone to a
dangling-reference group breaks their whole organization ACL, not just their access to that group.
Anyone holding `identity:users` update could do that to anyone. Refusing the addition closes that
off as well, on every path that writes membership.

Membership is the easier half of the job. Emptying a group of its members needs no authority over
the roles it carries, so members can be pulled out of a group carrying a live ungrantable role at
any point in the sequence, and the group can then be deleted outright — group DELETE is unguarded.
Deleting the group takes the members with it. So it is only the right move
when the group exists to carry the retiring service's roles and nothing else.
While the `Role` CR is still installed, no route can put anyone *into* such
a group. A decommissioning service's group cannot take on new members once
nobody holds its permissions. The SSO join is the exception. It can add a
person to a default group whose read-only roles nobody holds.

### Project Reference Cleanup

Projects use groups as access boundaries.

Because of that, deleting a group is not a local-only operation. The client must first remove the
group from any project `groupIDs` that still reference it, otherwise project-scoped access state
would drift.

## Invariants

- groups are the primary organization-local attachment point between members and roles
- `RoleIDs` are the actual delegated-authority payload of the group
- protected roles must never be attached to a group
- callers may only add roles they are allowed to grant in that organization; roles already on the
  group are not re-checked on subsequent writes
- adding a member to a group is a grant of that group's roles
- an addition is allowed only where the caller could grant every role the
  group carries, except in the SSO join
- the gate treats a principal as already a member by subject `id` alone (`HasMemberByID`), mirroring
  how `pkg/rbac` resolves membership; the recorded `issuer` and the display-only `email` take no part,
  and the `id` compares in canonical form
- removing a member from a group, and deleting a member principal, confer nothing and are not gated
- the SSO join is the one membership write that does not call
  `common.AllowGroupMembershipAddition`. The default-group rule bounds its grant
- role removals and group DELETE revoke without a role check, by design
- internal compatibility between `UserIDs` and `Subjects` should be maintained where possible
- group membership and role/service-account ID lists are normalized to first-occurrence unique values
- projects should not retain references to groups that no longer exist

## Caveats

- A group carrying a role from a broader-authority admin is frozen for member additions for everyone
  who cannot grant that role: they can still rename it, resend its role list, drop the role, remove
  members and delete it outright, but they cannot add a member on any path, because adding one would
  confer that role. The way out is to give the editor the role's permissions, not to relax the check.
- The gate binds authorization, not write atomicity. A refusal applies nothing, on every path. An
  infrastructure failure partway through a request that patches several groups can still leave some
  of them applied; see the TODO in [`pkg/handler/users`](../users/README.md) and the create caveat
  in [`pkg/handler/serviceaccounts`](../serviceaccounts/README.md).
- The package is partly a migration bridge because it must support both deprecated `UserIDs` and
  forward-looking `Subjects`.
- Groups may include external subjects that do not resolve to local `User` objects, so not every
  group member is necessarily backed by a local user record.
- Referential integrity across groups, users, service accounts, and projects is best-effort on top
  of Kubernetes storage rather than atomically enforced by the backing store.

## Related Documentation

- [`pkg/handler/users`](../users/README.md), which establishes organization membership that groups
  then bind to roles
- [`pkg/handler/serviceaccounts`](../serviceaccounts/README.md), which establishes the
  organization-local non-human identities that groups also bind to roles
- [`pkg/handler/projects`](../projects/README.md), which uses groups as project access boundaries
- [`pkg/rbac`](../../rbac/README.md), which defines the security rules around protected and
  grantable roles enforced here
- [`pkg/apis/unikorn/v1alpha1`](../../apis/unikorn/v1alpha1/README.md), which defines the stored
  `Group` resource and the `UserIDs` to `Subjects` migration context
