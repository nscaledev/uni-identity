# Runbook: identity API errors or slow (IdentityAPIErrors, IdentityAPISlow)

## What it means

The identity API server is failing more than 5% of its requests with 5xx
(`IdentityAPIErrors`), or its p95 latency is over 1 second
(`IdentityAPISlow`), summed over all replicas in one cluster. Both stay quiet
below 0.2 requests a second, so a few failures on a quiet night do not page.

Everything that signs in or checks a token goes through identity: console
sign-in, billing allocations (and so inference), region and compute. Callers
such as the billing gateway give up after 1 second, so a slow identity fails
them as surely as an erroring one.

The metric behind both is the HTTP RED histogram described in
[observability](../observability.md).

## First move

If a release went out in the last hour (identity, or a service that calls
it), roll it back first and investigate after. Releases are pinned in
`k8s-cluster-nks` (`componentVersions` in the cluster's `unikorn.yaml`);
revert the pull request that bumped them.

Look at the last changes there:

```sh
gh pr list -R nscaledev/k8s-cluster-nks --state merged --limit 10
```

## Find the cause

Server pods, their readiness and CPU:

```sh
kubectl -n unikorn-identity get deploy,pods -o wide | grep -- -server
kubectl -n unikorn-identity top pods | grep -- -server
```

Errors in the server logs (replace the pod name):

```sh
kubectl -n unikorn-identity logs <server-pod> --since=15m | grep -i -E 'error|deadline' | tail -50
```

What the logs usually say:

- `client rate limiter Wait returned an error` or `context deadline
  exceeded`: identity is spending more Kubernetes API calls than its client
  allows. Something is reading the Kubernetes API on every request instead of
  from the cache. That is a code fault: roll back.
- Pods at their CPU limit, no rate limiter errors: load has outgrown the
  replicas. Raise `server.replicas` in the identity chart values.
- Pods restarting or stuck starting: `UnikornPodCrashLooping` and
  `UnikornPodNotReady` cover those after 15 minutes. A pod that is Running
  but not ready or hung matches neither, so check `kubectl get pods` above.
- Errors only on one route: open the Identity API dashboard, which breaks
  errors and latency down by route.

## Fix

Roll back first, then fix forward. Do not raise the Kubernetes client limit
to make the errors go away: it only moves the load onto the cluster's API
server and etcd, which every service on the cluster depends on.
