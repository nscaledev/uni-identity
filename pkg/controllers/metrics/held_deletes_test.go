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

package metrics_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	otelprometheus "go.opentelemetry.io/otel/exporters/prometheus"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/unikorn-cloud/core/pkg/constants"
	unikornv1 "github.com/unikorn-cloud/identity/pkg/apis/unikorn/v1alpha1"
	"github.com/unikorn-cloud/identity/pkg/controllers/metrics"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clocktesting "k8s.io/utils/clock/testing"

	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
)

const (
	allocationsMetric = "unikorn_identity_project_delete_held_allocations"
	oldestMetric      = "unikorn_identity_project_delete_held_oldest_seconds"
)

var errBoom = errors.New("boom")

func now() time.Time { return time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC) }

func project(name string, deletingFor time.Duration) *unikornv1.Project {
	return projectIn("org", name, deletingFor)
}

func projectIn(org, name string, deletingFor time.Duration) *unikornv1.Project {
	p := &unikornv1.Project{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: org + "-ns",
			Name:      name,
			Labels:    map[string]string{},
		},
	}

	if org != "" {
		p.Labels[constants.OrganizationLabel] = org
	}

	if deletingFor > 0 {
		t := metav1.NewTime(now().Add(-deletingFor))
		p.DeletionTimestamp = &t
		p.Finalizers = []string{"test"}
	}

	return p
}

func allocation(name, project, kind string) *unikornv1.Allocation {
	return allocationIn("org", name, project, kind)
}

func allocationIn(org, name, project, kind string) *unikornv1.Allocation {
	a := &unikornv1.Allocation{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "project-ns",
			Name:      name,
			Labels: map[string]string{
				constants.ProjectLabel: project,
			},
		},
	}

	if org != "" {
		a.Labels[constants.OrganizationLabel] = org
	}

	if kind != "" {
		a.Labels[constants.ReferencedResourceKindLabel] = kind
	}

	return a
}

func builder(tb testing.TB, objects ...client.Object) *fake.ClientBuilder {
	tb.Helper()

	scheme := runtime.NewScheme()
	require.NoError(tb, unikornv1.AddToScheme(scheme))

	return fake.NewClientBuilder().WithScheme(scheme).WithObjects(objects...)
}

func start(tb testing.TB, cli client.Reader) *sdkmetric.ManualReader {
	tb.Helper()

	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))

	require.NoError(tb, metrics.RegisterHeldDeletes(provider.Meter("test"), cli, clocktesting.NewFakePassiveClock(now())))

	tb.Cleanup(func() { require.NoError(tb, provider.Shutdown(context.WithoutCancel(tb.Context()))) })

	return reader
}

// series is one collection, keyed by metric name then kind.
type series map[string]map[string]float64

func collect(tb testing.TB, reader *sdkmetric.ManualReader) (series, error) {
	tb.Helper()

	var collected metricdata.ResourceMetrics

	err := reader.Collect(tb.Context(), &collected)

	out := series{}

	for _, scope := range collected.ScopeMetrics {
		for _, m := range scope.Metrics {
			points := map[string]float64{}

			switch data := m.Data.(type) {
			case metricdata.Gauge[int64]:
				for _, p := range data.DataPoints {
					kind, _ := p.Attributes.Value("kind")
					require.Equal(tb, 1, p.Attributes.Len(), "kind must be the only attribute")
					points[kind.AsString()] = float64(p.Value)
				}
			case metricdata.Gauge[float64]:
				for _, p := range data.DataPoints {
					kind, _ := p.Attributes.Value("kind")
					require.Equal(tb, 1, p.Attributes.Len(), "kind must be the only attribute")
					points[kind.AsString()] = p.Value
				}
			default:
				tb.Fatalf("metric %q has unexpected data %T", m.Name, m.Data)
			}

			if len(points) > 0 {
				out[m.Name] = points
			}
		}
	}

	return out, err
}

func expect(t *testing.T, objects []client.Object, want series) {
	t.Helper()

	got, err := collect(t, start(t, builder(t, objects...).Build()))
	require.NoError(t, err)
	require.Equal(t, want, got)
}

func TestHeldAllocationCountedByKind(t *testing.T) {
	t.Parallel()

	expect(t, []client.Object{
		project("p1", time.Hour),
		allocation("a1", "p1", "server"),
		allocation("a2", "p1", "server"),
		allocation("a3", "p1", "network"),
	}, series{
		allocationsMetric: {"network": 1, "server": 2},
		oldestMetric:      {"network": 3600, "server": 3600},
	})
}

func TestNonDeletingProjectNotCounted(t *testing.T) {
	t.Parallel()

	expect(t, []client.Object{
		project("p1", 0),
		project("p2", time.Hour),
		allocation("a1", "p1", "server"),
		allocation("a2", "p2", "network"),
	}, series{
		allocationsMetric: {"network": 1},
		oldestMetric:      {"network": 3600},
	})
}

func TestMissingOrEmptyKindIsUnknown(t *testing.T) {
	t.Parallel()

	empty := allocation("a2", "p1", "")
	empty.Labels[constants.ReferencedResourceKindLabel] = ""

	expect(t, []client.Object{
		project("p1", time.Hour),
		allocation("a1", "p1", ""),
		empty,
	}, series{
		allocationsMetric: {"unknown": 2},
		oldestMetric:      {"unknown": 3600},
	})
}

func TestOldestSecondsUsesOldestDeletion(t *testing.T) {
	t.Parallel()

	expect(t, []client.Object{
		project("young", time.Minute),
		project("old", 3*time.Hour),
		allocation("a1", "young", "server"),
		allocation("a2", "old", "server"),
		allocation("a3", "young", "network"),
	}, series{
		allocationsMetric: {"network": 1, "server": 2},
		oldestMetric:      {"network": 60, "server": 10800},
	})
}

func TestNothingHeldEmitsNoSeries(t *testing.T) {
	t.Parallel()

	expect(t, []client.Object{
		project("deleting", time.Hour),
		project("live", 0),
		allocation("a1", "live", "server"),
	}, series{})
}

func TestSameProjectNameInAnotherOrgNotCounted(t *testing.T) {
	t.Parallel()

	expect(t, []client.Object{
		projectIn("org-a", "shared", time.Hour),
		projectIn("org-b", "shared", 0),
		allocationIn("org-a", "a1", "shared", "server"),
		allocationIn("org-b", "b1", "shared", "network"),
		allocationIn("org-b", "b2", "shared", "network"),
	}, series{
		allocationsMetric: {"server": 1},
		oldestMetric:      {"server": 3600},
	})
}

// Matching follows the allocation wait's equality selector: a project with
// no organization label is skipped, and an allocation must carry the label,
// so an empty value matches only an empty value.
func TestOrganizationLabelMatchesLikeTheWait(t *testing.T) {
	t.Parallel()

	emptyProject := projectIn("", "p2", time.Hour)
	emptyProject.Labels[constants.OrganizationLabel] = ""

	emptyAllocation := allocationIn("", "a3", "p2", "network")
	emptyAllocation.Labels[constants.OrganizationLabel] = ""

	// p1 has no organization label, so the wait never selects for it.
	emptyForUnlabelled := allocationIn("", "a4", "p1", "cluster")
	emptyForUnlabelled.Labels[constants.OrganizationLabel] = ""

	expect(t, []client.Object{
		projectIn("", "p1", time.Hour),
		emptyProject,
		allocationIn("", "a1", "p1", "server"),
		allocationIn("", "a2", "p2", "server"),
		emptyAllocation,
		emptyForUnlabelled,
	}, series{
		allocationsMetric: {"network": 1},
		oldestMetric:      {"network": 3600},
	})
}

func listFails(kind client.ObjectList) interceptor.Funcs {
	return interceptor.Funcs{
		List: func(ctx context.Context, cli client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if fmt.Sprintf("%T", list) == fmt.Sprintf("%T", kind) {
				return errBoom
			}

			return cli.List(ctx, list, opts...)
		},
	}
}

func TestListErrorDropsOnlyHeldSeries(t *testing.T) {
	t.Parallel()

	for name, failing := range map[string]client.ObjectList{
		"projects":    &unikornv1.ProjectList{},
		"allocations": &unikornv1.AllocationList{},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cli := builder(t, project("p1", time.Hour), allocation("a1", "p1", "server")).
				WithInterceptorFuncs(listFails(failing)).Build()

			got, err := collect(t, start(t, cli))
			require.ErrorIs(t, err, errBoom)
			require.Empty(t, got)
		})
	}
}

func TestAllocationsNotListedWhenNothingDeleting(t *testing.T) {
	t.Parallel()

	cli := builder(t, project("live", 0), allocation("a1", "live", "server")).
		WithInterceptorFuncs(listFails(&unikornv1.AllocationList{})).Build()

	got, err := collect(t, start(t, cli))
	require.NoError(t, err)
	require.Empty(t, got)
}

func TestCacheReadsAreBounded(t *testing.T) {
	t.Parallel()

	var deadlines []time.Time

	cli := builder(t, project("p1", time.Hour), allocation("a1", "p1", "server")).WithInterceptorFuncs(interceptor.Funcs{
		List: func(ctx context.Context, cli client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			deadline, _ := ctx.Deadline()
			deadlines = append(deadlines, deadline)

			return cli.List(ctx, list, opts...)
		},
	}).Build()

	_, err := collect(t, start(t, cli))
	require.NoError(t, err)
	require.Len(t, deadlines, 2, "projects and allocations")

	for _, deadline := range deadlines {
		require.WithinDuration(t, time.Now().Add(2*time.Second), deadline, 500*time.Millisecond)
	}
}

// The alert matches the scraped names, so pin them through the exporter
// core uses.
func TestScrapedNames(t *testing.T) {
	t.Parallel()

	registry := prometheus.NewRegistry()

	exporter, err := otelprometheus.New(otelprometheus.WithRegisterer(registry))
	require.NoError(t, err)

	provider := sdkmetric.NewMeterProvider(sdkmetric.WithReader(exporter))

	cli := builder(t, project("p1", time.Hour), allocation("a1", "p1", "server")).Build()
	require.NoError(t, metrics.RegisterHeldDeletes(provider.Meter("test"), cli, clocktesting.NewFakePassiveClock(now())))

	t.Cleanup(func() { require.NoError(t, provider.Shutdown(context.WithoutCancel(t.Context()))) })

	families, err := registry.Gather()
	require.NoError(t, err)

	names := map[string]bool{}
	for _, family := range families {
		names[family.GetName()] = true
	}

	require.True(t, names[allocationsMetric])
	require.True(t, names[oldestMetric])
}

func BenchmarkCollect(b *testing.B) {
	objects := make([]client.Object, 0, 11000)

	for i := range 1000 {
		objects = append(objects, project(fmt.Sprintf("p%d", i), time.Hour))
	}

	kinds := []string{"server", "network", "cluster", ""}

	for i := range 10000 {
		objects = append(objects, allocation(fmt.Sprintf("a%d", i), fmt.Sprintf("p%d", i%1000), kinds[i%4]))
	}

	reader := start(b, builder(b, objects...).Build())

	b.ReportAllocs()

	for b.Loop() {
		if _, err := collect(b, reader); err != nil {
			b.Fatal(err)
		}
	}
}
