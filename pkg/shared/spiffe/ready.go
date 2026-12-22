package spiffe

import (
	"context"
	"fmt"
	"sort"
	"time"

	aev1 "github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
	"github.com/argoproj/argo-events/pkg/shared/logging"
)

// retryInterval is the pause between failed attempts to get a first SVID.
const retryInterval = 5 * time.Second

// SensorSocketPaths returns the Workload API sockets a Sensor needs: those named
// by tls.spiffe on its triggers and on its EventBus. The list is sorted and
// has no duplicates. It is empty when the Sensor does not use spiffe.
func SensorSocketPaths(sensor *aev1.Sensor, bus *aev1.BusConfig) []string {
	seen := map[string]bool{}
	add := func(tls *aev1.TLSConfig) {
		if tls != nil && tls.Spiffe != nil && tls.Spiffe.SocketPath != "" {
			seen[tls.Spiffe.SocketPath] = true
		}
	}
	if sensor != nil {
		for _, t := range sensor.Spec.Triggers {
			if t.Template == nil {
				continue
			}
			if t.Template.HTTP != nil {
				add(t.Template.HTTP.TLS)
			}
			if t.Template.Kafka != nil {
				add(t.Template.Kafka.TLS)
			}
			if t.Template.NATS != nil {
				add(t.Template.NATS.TLS)
			}
			if t.Template.AzureServiceBus != nil {
				add(t.Template.AzureServiceBus.TLS)
			}
		}
	}
	if bus != nil {
		if bus.Kafka != nil {
			add(bus.Kafka.TLS)
		}
		if bus.JetStream != nil {
			add(bus.JetStream.TLS)
		}
	}
	paths := make([]string, 0, len(seen))
	for p := range seen {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	return paths
}

// Warm opens the Workload API source for each socket in the background and
// retries until it has a first SVID or ctx ends. Ready then answers without
// waiting.
func Warm(ctx context.Context, socketPaths []string) {
	for _, p := range socketPaths {
		go func() {
			log := logging.FromContext(ctx)
			for {
				_, err := sourceFor(p)
				if err == nil {
					return
				}
				log.Warnw("no SVID yet from the Workload API", "socketPath", p, "error", err)
				select {
				case <-ctx.Done():
					return
				case <-time.After(retryInterval):
				}
			}
		}()
	}
}

// Ready returns nil when every socket has delivered a first SVID. It never
// waits. Call Warm first, or nothing opens the sockets.
func Ready(socketPaths []string) error {
	for _, p := range socketPaths {
		sourcesMu.Lock()
		e, ok := sources[p]
		sourcesMu.Unlock()
		if !ok || !e.ready.Load() {
			return fmt.Errorf("no SVID yet from the Workload API at %s", p)
		}
		if _, err := e.src.GetX509SVID(); err != nil {
			return fmt.Errorf("no SVID from the Workload API at %s: %w", p, err)
		}
	}
	return nil
}
