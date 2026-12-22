package spiffe

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	aev1 "github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
)

const (
	sockA = "/a/agent.sock"
	sockB = "/b/agent.sock"
	sockC = "/c/agent.sock"
	sockD = "/d/agent.sock"
)

func tlsAt(socket string) *aev1.TLSConfig {
	return &aev1.TLSConfig{Spiffe: &aev1.SPIFFEConfig{SocketPath: socket}}
}

func TestSensorSocketPaths(t *testing.T) {
	sensor := &aev1.Sensor{Spec: aev1.SensorSpec{Triggers: []aev1.Trigger{
		{Template: &aev1.TriggerTemplate{HTTP: &aev1.HTTPTrigger{TLS: tlsAt(sockB)}}},
		{Template: &aev1.TriggerTemplate{HTTP: &aev1.HTTPTrigger{TLS: tlsAt(sockB)}}},
		{Template: &aev1.TriggerTemplate{Kafka: &aev1.KafkaTrigger{TLS: tlsAt(sockC)}}},
		{Template: &aev1.TriggerTemplate{NATS: &aev1.NATSTrigger{TLS: tlsAt(sockD)}}},
		// TLS without spiffe, and a trigger without TLS, add nothing.
		{Template: &aev1.TriggerTemplate{HTTP: &aev1.HTTPTrigger{TLS: &aev1.TLSConfig{Enabled: true}}}},
		{Template: &aev1.TriggerTemplate{HTTP: &aev1.HTTPTrigger{}}},
		{},
	}}}
	bus := &aev1.BusConfig{Kafka: &aev1.KafkaBus{TLS: tlsAt(sockA)}}

	assert.Equal(t, []string{sockA, sockB, sockC, sockD}, SensorSocketPaths(sensor, bus))
	assert.Empty(t, SensorSocketPaths(&aev1.Sensor{}, &aev1.BusConfig{}))
	assert.Empty(t, SensorSocketPaths(nil, nil))

	js := &aev1.BusConfig{JetStream: &aev1.JetStreamConfig{TLS: tlsAt(sockA)}}
	assert.Equal(t, []string{sockA}, SensorSocketPaths(nil, js))
}

func TestReadyWaitsForFirstSVID(t *testing.T) {
	const sock = "/ready-test/agent.sock"
	release := make(chan struct{})
	orig := newSource
	newSource = func(ctx context.Context, _ string) (x509Source, error) {
		select {
		case <-release:
			return &fakeSource{}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	sourcesMu.Lock()
	delete(sources, sock)
	sourcesMu.Unlock()
	t.Cleanup(func() {
		newSource = orig
		sourcesMu.Lock()
		delete(sources, sock)
		sourcesMu.Unlock()
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	Warm(ctx, []string{sock})

	// The agent has not answered: not ready, and Ready does not block.
	start := time.Now()
	require.Error(t, Ready([]string{sock}))
	assert.Less(t, time.Since(start), time.Second)

	close(release)
	require.Eventually(t, func() bool { return Ready([]string{sock}) == nil }, 5*time.Second, 10*time.Millisecond)
}

func TestReadyWithoutWarmIsNotReady(t *testing.T) {
	assert.Error(t, Ready([]string{"/never-warmed/agent.sock"}))
	assert.NoError(t, Ready(nil))
}
