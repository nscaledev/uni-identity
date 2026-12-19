# `pkg/handler/users`

This package manages user membership at the boundary between global identity and
organization-local participation.

## Intent

Unlike most handler clients, this package does not manage a single resource kind in a single
scope.

It coordinates two related resources:

- the global `User` record in the identity namespace
- the organization-scoped `OrganizationUser` record in the organization namespace

Its job is to keep those two layers aligned while also reconciling group membership for the user
inside the organization.

## What Is Specific Here

### Global Identity Plus Organization Membership

User creation is not ordinary CRUD on one object.

The client first gets or creates the global `User` identified by subject, then gets or creates the
organization-local `OrganizationUser` membership, then reconciles group membership inside that
organization.

That makes this package the bridge between:

- "this identity exists in the system"
- "this identity is a member of this organization"
- "this identity belongs to these groups in this organization"

### Group Membership Reconciliation

Group membership is maintained indirectly through group resources rather than being stored only on
the user.

When a user is created, updated, or deleted in an organization, this client walks the group's list
and adds or removes both:

- the legacy `UserIDs` membership
- the newer subject-based membership

So this package is not just a membership record manager. It is also one side of the compatibility
bridge between old and new group-membership representations.

### Subject Matching

`Create` finds an existing global `User` through
[`MatchSubject`](../../apis/unikorn/v1alpha1/README.md#subject-matching). As a result, an address
that differs from a stored record only in case reuses that record and does not add a second one. If
no record matches, the new record stores the subject in canonical form. If the subject folds onto
two or more records and matches none exactly, `Create` fails with a consistency error before it
writes a record.

`Create` also refuses a subject whose `strings.ToLower` form differs from its A to Z fold, such as
one with KELVIN SIGN (U+212A), through
[`LowersOnlyASCII`](../../apis/unikorn/v1alpha1/README.md#subject-matching). The fold above
changes only A to Z. Other systems can lower-case an address with full Unicode rules, and such a
subject would not keep its identity there. A lower-case non-ASCII letter is accepted. Group subject
entries are not checked, because identity compares them in the A to Z form. The refusal comes
before any record is read or written.

Group subject entries compare in canonical form on both sides. As a result, a membership read and
a removal find an entry that is stored in another case. The entries that this client writes carry
the canonical form of the stored subject, so an entry is canonical even when its record is not.

### Membership Additions Are Grants

Putting a user into a group hands them every role that group carries, so it is a grant and is
checked as one. Except for the SSO join, the add branch of the reconciliation
refuses unless the caller could grant each of the group's roles in that
organization. The refusal names the role. This is the same rule
[`pkg/handler/groups`](../groups/README.md) applies to membership written
through the group itself. The check lives in `pkg/handler/common`, so both
entry points share it. A user write cannot sidestep the group write's guard.

The SSO join is the one addition with no grant check here. See
[Join Of A New Member](#join-of-a-new-member). `pkg/handler/sso` decides that
grant with the default-group rule, before it calls this package.

The check keys on the change, not on the request: re-sending a group the user already belongs to
confers nothing new and passes. Membership has two representations, the deprecated `UserIDs` list
and the subject list, but `pkg/rbac` resolves a user into a group through the subject list only. A
user already in the subject list is a member, so filling in the `UserIDs` half confers nothing and
is not gated. A user only in the `UserIDs` list holds nothing, so writing the subject half is a
grant and is gated.

For the same reason, the already-a-member test matches subjects by ID alone, mirroring how
`pkg/rbac` actually resolves membership (see `GroupSpec.HasMemberByID`). Subject records written
before issuers were recorded carry an empty issuer and still confer the group's roles, so an
issuer-qualified comparison would read a no-op re-send of such a membership as an addition and
refuse it — the frozen-group failure this gate exists to avoid. If RBAC matching ever becomes
issuer-qualified, the gate must move with it.

The comparisons that write and read membership match the same way, and for the same reason.
`addToGroup` treats any subject with that ID as already present, so filling in a legacy membership
does not append a second, issuer-qualified record. `removeFromGroup` deletes every record with that
ID, so leaving a group removes a legacy empty-issuer member rather than stripping only the record
this deployment wrote — which would report success while leaving the principal an RBAC member. The
reported `groupIDs` are built from the same ID comparison, so a subject-only membership is not
invisible over the API.

Removing a user from a group takes authority away rather than handing it out, so the remove branch
is unguarded. Deletion is exempt for the same reason — it reconciles against an empty group list,
so it only ever removes, and a user must remain deletable even when they sit in a group nobody can
grant the roles of.

Except for the SSO join, reconciliation is validate-then-apply. Every group
the user would newly join is grant-checked
before the first group is patched. A write that joins one group the caller may grant and another
they may not is refused whole, leaving both untouched, rather than applying the permitted half and
then failing. Without that, whether a partial grant landed would depend on the order the groups
came back in.

Create runs the same check earlier still — before the global `User` and the `OrganizationUser` are
written, not just before the group patches. A create refused on its group membership therefore
leaves no records at all, rather than an account the caller was told it could not create. Because
create is idempotent, the check resolves any records the subject already has first, so memberships
they already hold are exempt just as they are on update.

That ordering is a guarantee about *refusals*, not about failures. No authorization decision is
ever discovered after a write has landed. It does not make the write atomic — see the TODO on
partial-failure behaviour below.

A group ID the organization does not have is refused rather than dropped. Reconciliation walks the
groups that exist and asks of each whether the request names it, so an ID matching nothing matches
no branch: without the check the caller would get a success whose body simply does not mention the
group it asked for.

### Join Of A New Member

The SSO join reaches this package through three functions. They give the
caller no create path of its own.

- `CheckSubject` checks a subject and returns its folded form. The users
  route and the join both use it.
- `Member` reads the membership of a subject in an organization. It finds
  the `User` through `common.GetUserBySubject`. Only `userdb.ErrUserNotFound`
  is a cache miss. An `OrganizationUser` in any state makes a member. A nil
  member means that the person is not a member.
- `JoinNewMember` makes the person a member of exactly one group.

`JoinNewMember` makes no grant check. The caller decides the grant. These
rules hold for it:

- The person gets both halves of the membership in the one group.
- The person leaves every other group.
- The group always gets a patch, also when the membership does not change.
  So the lock on the listed group catches a change after the list.
- A group patch that finds the group changed answers 409 in both modes. A
  patch that finds the group gone answers 409 in join mode only.
- A missing `User` is created first, active, on its deterministic name.
- The `OrganizationUser` is created last, active. A join that fails earlier
  grants nothing, and the caller can send it again.
- The bool is true only when this request made the person a member. It is
  false for a person who became a member during the request. The member and
  its groups are then read live again.

### Read Model Aggregation

The user read model is assembled from multiple sources:

- subject and session activity come from the global `User`
- organization-local state comes from the `OrganizationUser`
- group membership comes from the organization's groups

This is why list and get operations are more aggregation-oriented than most of the other handler
clients.

`List` lists the organization's `OrganizationUser`s live, then reads each member's `User` by name
from the informer cache, with one live `Get` on a miss (`common.GetUserByName`). It makes no live
`User` `List`. A member whose `User` is in neither is a 500 consistency error, never a skipped row. A
cached `User` name always means the same person (see the userdb README's "Readers", unless a `User`
is deleted or edited outside the API), so the cache can miss a user but never name the wrong one. The lookup by subject on the create path still reads
every `User` from the API server.

## Invariants

- global identity and organization membership are distinct layers and must not be collapsed into a
  single resource model
- global users use a deterministic name derived from their immutable subject; organization users
  use one derived from their organization and global user
- an organization must have at most one `OrganizationUser` membership for a given global `User`
- repeated create requests reuse the existing `OrganizationUser` without mutating its state; callers
  must use update to intentionally change organization-local state
- organization membership changes must keep group membership consistent with the requested
  `groupIDs`
- a requested group that does not exist in the organization is an error, not a silently dropped
  part of the write
- create and update answer a missing group, and create answers a subject that is not a bare email
  address or whose lower case differs from its A to Z fold, with HTTP 400; both operations declare
  400 in the OpenAPI schema. A display name or angle brackets are refused, because a sign-in claim
  carries the bare address and never matches such a record. A subject whose lower case differs from
  its A to Z fold is refused, because other systems can lower-case an address with full Unicode
  rules and the subject would not keep its identity there
- adding a user to a group is a grant of that group's roles
- an addition is allowed only where the caller could grant every role the
  group carries, except in the SSO join
- removals and user deletion are not gated
- the SSO join is the one addition with no grant check here, because
  `pkg/handler/sso` decides that grant with the default-group rule
- a principal present in either membership representation is already a member, so completing the
  other half is not an addition
- a refused membership addition applies none of the write's other additions, and on create writes
  no user records either
- user read responses are assembled from global user state, organization membership state, and
  group membership state together
- the API-managed path only allows bare email-address subjects for normal user creation

Legacy random-named records remain readable while there is exactly one matching record. Multiple
records for one subject, legacy or deterministic, or for one membership are a consistency error,
and `Create` refuses them before writing. Lookups by subject rely on this check rather than
repeating it. New writes use deterministic
names, so Kubernetes conflict handling makes concurrent creates converge on the same records.

That convergence needs every writer to use deterministic names. While a rollout replaces a pod
that still writes random names, two creates for the same new subject or membership, one on each
pod, leave a legacy record beside the deterministic one. Lookups then return the deterministic
record, and `Create` for that subject fails with a consistency error until the random-named record
is deleted. `hack/identity-duplicate-records-check.py` lists such duplicates, for Users,
OrganizationUsers and Quotas, and is meant to run after a rollout.

## Caveats

- The package is more stateful than most handler clients because create, update, and delete can
  touch users, organization users, and groups in one logical operation.
- Because group membership compatibility is maintained here as well as in the groups client,
  cross-client consistency matters more than local code shape.

## TODO

- Revisit partial-failure behaviour in create/update/delete flows that mutate organization users
  and then reconcile groups, so membership state does not drift if later steps fail. Authorization
  no longer contributes: every grant in a request is settled before that request writes anything.
  What remains is infrastructure failure partway through a multi-object write — a conflict or an
  API-server error on the third of four group patches leaves the first two applied, and on update
  the organization user is patched before group reconciliation starts. Closing that needs a
  rollback or a single-object write.
- Revisit list resilience so an orphaned `OrganizationUser` -> `User` reference does not
  necessarily fail the entire organization user listing.

## Related Documentation

- [`pkg/handler/organizations`](../organizations/README.md), which provides the parent
  organization scope and namespace handoff used here
- [`pkg/handler/groups`](../groups/README.md), which owns the group resources this package
  reconciles membership into, and documents the guard rails on their roles
- [`pkg/handler/sso`](../sso/README.md), whose join calls `CheckSubject`,
  `Member` and `JoinNewMember`
- [`pkg/userdb`](../../userdb/README.md), which shields authn/authz consumers from the raw local
  `User` and `OrganizationUser` storage joins that this package mutates
- [`pkg/apis/unikorn/v1alpha1`](../../apis/unikorn/v1alpha1/README.md), which defines the stored
  `User`, `OrganizationUser`, and group membership compatibility fields
- [`pkg/oauth2`](../../oauth2/README.md), which consumes global user state for authentication and
  session handling
