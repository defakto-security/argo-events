package pulsar

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"

	"github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
)

func TestStartListeningRejectsSpiffe(t *testing.T) {
	l := &EventListener{
		PulsarEventSource: v1alpha1.PulsarEventSource{
			TLS: &v1alpha1.TLSConfig{
				ClientCertSecret: &corev1.SecretKeySelector{Key: "cert"},
				ClientKeySecret:  &corev1.SecretKeySelector{Key: "key"},
				Spiffe: &v1alpha1.SPIFFEConfig{
					SocketPath:    "/spiffe-workload-api/spire-agent.sock",
					PeerSpiffeIDs: []string{"spiffe://td/sa/pulsar"},
				},
			},
		},
	}
	err := l.StartListening(context.Background(), nil)
	assert.ErrorContains(t, err, "tls.spiffe is not supported yet")
}
