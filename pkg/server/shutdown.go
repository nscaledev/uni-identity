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
	"net/http"
	"time"

	"github.com/unikorn-cloud/core/pkg/options"
	"github.com/unikorn-cloud/identity/pkg/readiness"
)

// HealthListenAddress serves the readiness probe. The Service does not expose
// it, so the ingress cannot route to it.
const HealthListenAddress = ":6081"

// lifecycle times how a replica leaves service. The chart's
// terminationGracePeriodSeconds must cover the delay, the drain and core's
// final scrape.
type lifecycle struct {
	// delay is how long the server keeps serving after it reports not ready,
	// so endpoint removal reaches every node before connections are refused.
	delay time.Duration

	// drain bounds how long in-flight requests get to finish.
	drain time.Duration

	// sleep lets tests hold the delay open.
	sleep func(time.Duration)
}

const (
	shutdownDelay = 5 * time.Second
	shutdownDrain = 10 * time.Second
	// finalScrape is how long core's RunWithMetrics may keep serving metrics
	// after Serve returns, waiting for a final scrape.
	finalScrape = 35 * time.Second
)

// NewHealthServer serves the readiness probe on /readyz.
func NewHealthServer(ready *readiness.Checker) *http.Server {
	mux := http.NewServeMux()
	mux.Handle("GET /readyz", ready)

	return &http.Server{
		Addr:              HealthListenAddress,
		Handler:           mux,
		ReadHeaderTimeout: time.Second,
	}
}

// Serve is the work core's RunWithMetrics runs for the API server. It runs
// serve until ctx is done, then takes the replica out of service: it reports
// not ready, keeps serving for a delay, then drains server. It stops the
// background work once the drain has finished, so requests in the drain still
// read a live cache.
func Serve(ctx context.Context, server *http.Server, serve func() error, ready *readiness.Checker, stopBackground context.CancelFunc) error {
	l := lifecycle{delay: shutdownDelay, drain: shutdownDrain, sleep: time.Sleep}

	return l.serve(ctx, server, serve, ready, stopBackground)
}

func (l lifecycle) serve(ctx context.Context, server *http.Server, serve func() error, ready *readiness.Checker, stopBackground context.CancelFunc) error {
	defer stopBackground()

	// Not stopped by ctx: the server keeps serving through the delay.
	stopping, stop := context.WithCancel(context.WithoutCancel(ctx))
	defer stop()

	go func() {
		select {
		case <-ctx.Done():
		case <-stopping.Done():
			return
		}

		ready.Stopping()
		l.sleep(l.delay)
		stop()
	}()

	return options.ServeHTTP(stopping, server, serve, l.drain)
}
