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

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/unikorn-cloud/core/pkg/openapi/helpers"
	"github.com/unikorn-cloud/core/pkg/server/middleware/cors"
	identityapi "github.com/unikorn-cloud/identity/pkg/openapi"
)

func TestNewRouterTracesOnlyResolvedRoutes(t *testing.T) { //nolint:paralleltest // swaps the global tracer provider the middleware reads.
	recorder := tracetest.NewSpanRecorder()
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder)))
	t.Cleanup(func() { otel.SetTracerProvider(previous) })

	schema, err := helpers.NewSchema(identityapi.GetSwagger)
	require.NoError(t, err)
	router, err := (&Server{CORSOptions: cors.Options{AllowedOrigins: []string{"*"}}}).newRouterWithMeter(schema, sdkmetric.NewMeterProvider().Meter("test"))
	require.NoError(t, err)
	router.Get("/api/v1/organizations/{organizationID}", func(http.ResponseWriter, *http.Request) {})

	for _, path := range []string{"/api/v1/organizations/org-1", "/.git/config"} {
		router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://identity"+path, nil))
	}

	spans := recorder.Ended()
	require.Len(t, spans, 1)
	require.Equal(t, "GET /api/v1/organizations/{organizationID}", spans[0].Name())
}
