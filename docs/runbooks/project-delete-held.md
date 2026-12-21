# Runbook: project delete held (ProjectDeleteHeld)

## What it means

A project has been deleting for over two hours and still has allocations
of the named resource kind (`kind`). The project controller waits while any
Allocation still carries the project's organization and project labels.
There is no timeout. `kind` is the API resource type of the allocation's
owner (e.g. `server`), which names the service that made it; `unknown`
means the allocation's kind label is absent, empty, or literally `unknown`.

The allocations may not be what holds the project right now: a foreign
finalizer or the descendant sweep can hold it first. Check the project's
condition message (below) before chasing the service.

The two metrics behind it are described in
[observability](../observability.md#held-project-deletes).

## Find them

Deleting projects, oldest first:

```sh
kubectl get projects.identity.unikorn-cloud.org -A --sort-by=.metadata.deletionTimestamp \
  -o custom-columns=NS:.metadata.namespace,NAME:.metadata.name,ORG:.metadata.labels.unikorn-cloud\\.org/organization,DELETING:.metadata.deletionTimestamp \
  | grep -v '<none>$'
```

Allocations of the alert's kind, with their organization and project; the
held ones are those whose project is in the list above:

```sh
kubectl get allocations.identity.unikorn-cloud.org -A \
  -l unikorn-cloud.org/resource-kind=<kind> \
  -L unikorn-cloud.org/organization,unikorn-cloud.org/project
```

List the allocations of one deleting project, by kind:

```sh
kubectl get allocations.identity.unikorn-cloud.org -A \
  -l unikorn-cloud.org/organization=<org-id>,unikorn-cloud.org/project=<project-id>,unikorn-cloud.org/resource-kind=<kind>
```

For `unknown`, run it three times: absent, empty, and literally `unknown`:

```sh
kubectl get allocations.identity.unikorn-cloud.org -A \
  -l 'unikorn-cloud.org/organization=<org-id>,unikorn-cloud.org/project=<project-id>,!unikorn-cloud.org/resource-kind'
kubectl get allocations.identity.unikorn-cloud.org -A \
  -l 'unikorn-cloud.org/organization=<org-id>,unikorn-cloud.org/project=<project-id>,unikorn-cloud.org/resource-kind='
kubectl get allocations.identity.unikorn-cloud.org -A \
  -l 'unikorn-cloud.org/organization=<org-id>,unikorn-cloud.org/project=<project-id>,unikorn-cloud.org/resource-kind=unknown'
```

An `unknown` allocation names no owner kind. `kubectl get -o yaml` it: the
`unikorn-cloud.org/resource-id` label (if set) names the resource, the
`unikorn-cloud.org/creator` annotation (if set) who made it, and
`spec.allocations[*].kind` the quota it counts (e.g. `servers`).

What holds the project now: `awaiting N allocations (kind=n, ...)` means the
allocations; plain `deprovisioning` means something else (a finalizer, the
descendant sweep); reason `Errored` ("an unexpected error occurred") means
the controller is failing, so read its logs.

```sh
kubectl get projects.identity.unikorn-cloud.org -n <namespace> <project-id> \
  -o jsonpath='{.metadata.finalizers}{"\n"}{range .status.conditions[*]}{.type}: {.reason}: {.message}{"\n"}{end}'
```

## Fix

The owning service must delete its resource, then its allocation. Raise
it with that service's team.

Last resort: delete the allocation by hand, only once you have confirmed
the resource it refers to is gone.

```sh
kubectl delete allocations.identity.unikorn-cloud.org -n <namespace> <name>
```

Never add a timeout or a reaper to the project controller. It would
delete allocations of resources that still exist.
