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
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unikorn-cloud/identity/pkg/readiness"
)

// get returns the response status, or 0 if the request failed.
func get(ctx context.Context, url string) int {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0
	}

	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return 0
	}

	response.Body.Close()

	return response.StatusCode
}

// TestServeLeavesServiceInOrder checks that once stopped, Serve reports not
// ready while still serving, then drains, and stops the background work only
// after the drain.
func TestServeLeavesServiceInOrder(t *testing.T) {
	t.Parallel()

	entered := make(chan struct{})
	release := make(chan struct{})

	mux := http.NewServeMux()
	mux.HandleFunc("/held", func(w http.ResponseWriter, _ *http.Request) {
		close(entered)
		<-release
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})

	server := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}

	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	require.NoError(t, err)

	url := "http://" + listener.Addr().String()

	delayed := make(chan struct{})
	endDelay := make(chan struct{})
	l := lifecycle{
		drain: 5 * time.Second,
		sleep: func(time.Duration) {
			close(delayed)
			<-endDelay
		},
	}

	ready := readiness.New()
	background, stopBackground := context.WithCancel(t.Context())
	ctx, stop := context.WithCancel(t.Context())

	served := make(chan error, 1)

	go func() {
		served <- l.serve(ctx, server, func() error { return server.Serve(listener) }, ready, stopBackground)
	}()

	held := make(chan int, 1)

	go func() { held <- get(t.Context(), url+"/held") }()

	<-entered
	stop()
	<-delayed

	require.ErrorIs(t, ready.Check(t.Context()), readiness.ErrStopping, "readiness fails first")
	require.Equal(t, http.StatusNoContent, get(t.Context(), url), "new requests are served during the delay")

	close(endDelay)

	select {
	case <-served:
		require.Fail(t, "Serve returned while a request was in flight")
	case <-time.After(200 * time.Millisecond):
	}

	require.NoError(t, background.Err(), "background work runs during the drain")

	close(release)

	require.Equal(t, http.StatusNoContent, <-held)
	require.NoError(t, <-served)
	require.ErrorIs(t, background.Err(), context.Canceled, "background work stops after the drain")
}

// TestShutdownFitsTheGracePeriod guards the chart's
// terminationGracePeriodSeconds of 60, which hack/check_chart_render.sh checks.
func TestShutdownFitsTheGracePeriod(t *testing.T) {
	t.Parallel()

	require.Less(t, shutdownDelay+shutdownDrain+finalScrape, 60*time.Second)
}
