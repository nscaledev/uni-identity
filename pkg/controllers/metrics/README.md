# Controller metrics

## Purpose

This package publishes, through the configured OpenTelemetry meter, the build
identity and leader-ready state of each Identity controller manager, and the
project controller's held project delete gauges.

`unikorn_identity_controller_build_info` is `1` for the lifetime of a controller
process. `unikorn_controller_ready` becomes `1` only after its cache has synced
and it has acquired the manager leader lease. Both metrics carry the controller
name, version, and revision.

The readiness gauge name is platform-generic so one query can aggregate it
across services; the emitting service is identified by the `service` label
core's `SetupMetrics` adds to every scraped series.

## Held project deletes

`RegisterHeldDeletes` registers two OTel observable gauges and one callback
for the project controller, for the life of the process.

- It reads only the client it is given (the manager's cache). Projects are
  listed every scrape; Allocations only while some Project is deleting.
- A List on a kind with no informer yet starts a cluster-wide list/watch and
  waits for it to sync; it then stays in memory. The Allocation informer is
  the one the project's allocation wait already uses.
- Both lists share one 2s timeout per scrape. The SDK runs the callbacks of
  concurrent scrapes one at a time, so a scrape can wait 2s for each earlier
  scrape while an informer first syncs; with two scrapers that is 4s, below a
  10s scrape timeout.
- A read error is returned to the SDK, which logs it and drops only these
  series for that scrape; the rest of `/metrics` is served. Once both
  informers have synced a read cannot fail, so a broken watch shows as a
  frozen count while the age keeps rising.
- Projects match allocations the way the allocation wait's equality selector
  does: a project needs an organization label, and an allocation must carry
  the label (an empty value matches only an empty value).

Metric names, labels and alerting are in
[observability](../../../docs/observability.md#held-project-deletes); the
[runbook](../../../docs/runbooks/project-delete-held.md) says what to do.
