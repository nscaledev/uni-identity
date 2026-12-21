/*
Copyright 2026 Nscale.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package metrics

import (
	"context"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/unikorn-cloud/core/pkg/constants"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	identityconstants "github.com/unikorn-cloud/identity/pkg/constants"

	"k8s.io/utils/clock"

	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	heldAllocationsName = "unikorn_identity_project_delete_held_allocations"
	heldOldestName      = "unikorn_identity_project_delete_held_oldest_seconds"

	// collectTimeout bounds one scrape's cache reads. A cached list with no
	// informer yet waits for it to sync. The SDK runs callbacks of concurrent
	// scrapes one at a time, so a scrape can wait this long per earlier scrape;
	// see the README's "Held project deletes" section.
	collectTimeout = 2 * time.Second
)

// RegisterHeldDeletes reports, per resource kind, the allocations of deleting
// projects and how long the oldest such project has been deleting, read from
// the given (cached) reader at scrape time for the life of the process. See
// the README's "Held project deletes" section.
func RegisterHeldDeletes(meter metric.Meter, reader client.Reader, clock clock.PassiveClock) error {
	allocations, err := meter.Int64ObservableGauge(heldAllocationsName,
		metric.WithDescription("Allocations of deleting projects, by owning resource kind."))
	if err != nil {
		return err
	}

	oldest, err := meter.Float64ObservableGauge(heldOldestName,
		metric.WithDescription("Seconds since the oldest deleting project with allocations of this resource kind began deleting."))
	if err != nil {
		return err
	}

	// A read error goes to the SDK, which logs it and drops only these series
	// for that scrape.
	_, err = meter.RegisterCallback(func(ctx context.Context, observer metric.Observer) error {
		ctx, cancel := context.WithTimeout(ctx, collectTimeout)
		defer cancel()

		kinds, err := heldKinds(ctx, reader)
		if err != nil {
			return err
		}

		now := clock.Now()

		for kind, held := range kinds {
			options := metric.WithAttributes(attribute.String("kind", kind))

			observer.ObserveInt64(allocations, held.count, options)
			observer.ObserveFloat64(oldest, now.Sub(held.since).Seconds(), options)
		}

		return nil
	}, allocations, oldest)

	return err
}

type heldKind struct {
	count int64
	since time.Time
}

// projectKey identifies a project the way an allocation's labels do.
type projectKey struct {
	organization string
	project      string
}

// deletingProjects returns when each project with a deletion timestamp began
// deleting, keyed by the labels the allocation wait selects on. A project with
// no organization label has no wait, so it is skipped.
func deletingProjects(ctx context.Context, reader client.Reader) (map[projectKey]time.Time, error) {
	var projects unikornv1.ProjectList

	if err := reader.List(ctx, &projects, client.UnsafeDisableDeepCopy); err != nil {
		return nil, err
	}

	deleting := map[projectKey]time.Time{}

	for i := range projects.Items {
		project := &projects.Items[i]

		if project.DeletionTimestamp == nil {
			continue
		}

		labels, err := project.ResourceLabels()
		if err != nil {
			continue
		}

		deleting[projectKey{labels[constants.OrganizationLabel], labels[constants.ProjectLabel]}] = project.DeletionTimestamp.Time
	}

	return deleting, nil
}

// heldKinds tallies the allocations of the deleting projects by kind. It
// lists allocations only while a project is deleting.
func heldKinds(ctx context.Context, reader client.Reader) (map[string]*heldKind, error) {
	deleting, err := deletingProjects(ctx, reader)
	if err != nil || len(deleting) == 0 {
		return nil, err
	}

	var allocations unikornv1.AllocationList

	if err := reader.List(ctx, &allocations, client.UnsafeDisableDeepCopy); err != nil {
		return nil, err
	}

	kinds := map[string]*heldKind{}

	for i := range allocations.Items {
		allocation := &allocations.Items[i]

		// An equality selector needs the label present, even if empty.
		organization, ok := allocation.Labels[constants.OrganizationLabel]
		if !ok {
			continue
		}

		since, ok := deleting[projectKey{organization, allocation.Labels[constants.ProjectLabel]}]
		if !ok {
			continue
		}

		kind := allocation.Labels[constants.ReferencedResourceKindLabel]
		if kind == "" {
			kind = identityconstants.UnknownResourceKind
		}

		held, ok := kinds[kind]
		if !ok {
			held = &heldKind{since: since}
			kinds[kind] = held
		}

		held.count++

		if since.Before(held.since) {
			held.since = since
		}
	}

	return kinds, nil
}
