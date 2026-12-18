# ssoattach

The rule that decides which organizations a customer SSO connection serves.

## Purpose

Several organizations can use the SSO connection of one owner. The owner
records its consent in `sharedWithOrganizationIDs` of its `OrganizationSSO`
record. `Evaluate` is the only implementation of the rule that turns the
records into the reach of a connection. No other code decides which
organizations a connection serves.

## The Rule

A connection is on only while the record of its owner names it with a state
other than `none`. It then serves the owner. It also serves each organization
whose record names it with a state other than `none` and that the owner's
record lists. When the owner has the state `none` or has no record, the
connection is off for every organization.

- A record names a connection only by `connectionID`. No rule reads
  `connectionName`.
- The organization of a record is its `unikorn-cloud.org/organization` label.
  A record with no such label counts for no organization.
- An organization with more than one record counts as having none. So the
  order of the records never changes the result.
- An owner that lists itself is still served only once.

## Inputs And Result

`Evaluate` is pure. It takes the owner organization ID, the connection ID and
the records, and it returns the result. It takes no client, no context and no
logger.

The caller gives the owner. `Evaluate` never takes the owner from a record. So
a record that names the connection, with no record of the owner, leaves the
connection off.

The result holds three values:

- `On` says whether the connection works.
- `Served` holds the owner first, then each attached organization in ID order.
  Each entry carries the state of its own record.
- `Unconsented` holds each organization other than the owner whose record
  names the connection with a state other than `none`. It holds only those
  that the record of the owner does not list. Such an organization is never
  served. The caller logs it.

## Callers

Each caller takes the owner from a source that a writer of the records cannot
set.

- The SSO GET of identity, in [`pkg/handler/sso`](../handler/sso/README.md),
  takes the organization of the path. This caller exists. Only a
  system-account GET with no impersonation calls `Evaluate`.
- The passport of identity will take the owner from the authn claim of the
  token. It will call `Evaluate` on the live records at each request.
- The uni-auth0 reconciler will take the owner from the metadata of the
  connection. It will import this package and call `Evaluate` on the records
  that it reads.

The passport and uni-auth0 do not exist in this form yet. When they do, they
hold no second implementation of the rule. uni-auth0 will read the records
from the Kubernetes API. The docs of
[`pkg/apis/unikorn/v1alpha1`](../apis/unikorn/v1alpha1/README.md) state that
exception.

One check stays outside the function. org-service will refuse the write of an
attaching record that the record of the owner does not list. That check
decides no reach.

## Shared Cases

`Cases` returns the table of cases of the rule. It is exported, so an
importer can drive its own tests with the same cases. Each call builds a new
table, so a test that changes its copy changes no other test. A change of the
rule changes `Cases`, and every importer test then checks the new rule.
