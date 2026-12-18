package sensor

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"

	"github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
)

const (
	spiffeTestSocket = "/run/spiffe/agent.sock"
	spiffeTestPeer   = "spiffe://*/ns/temporal/sa/temporal-server/*"
	spiffeTestName   = "spiffe-trigger"
)

func spiffeTLS() *v1alpha1.TLSConfig {
	return &v1alpha1.TLSConfig{Spiffe: &v1alpha1.SPIFFEConfig{
		SocketPath:    spiffeTestSocket,
		PeerSpiffeIDs: []string{spiffeTestPeer},
	}}
}

// badSpiffeTLS has a socket path that is not absolute.
func badSpiffeTLS() *v1alpha1.TLSConfig {
	tls := spiffeTLS()
	tls.Spiffe.SocketPath = "agent.sock"
	return tls
}

func payload() []v1alpha1.TriggerParameter {
	return []v1alpha1.TriggerParameter{{
		Src:  &v1alpha1.TriggerParameterSource{DependencyName: testDep, DataKey: "body"},
		Dest: "x",
	}}
}

func TestValidateTriggerTLSSpiffe(t *testing.T) {
	http := func(tls *v1alpha1.TLSConfig) *v1alpha1.TriggerTemplate {
		return &v1alpha1.TriggerTemplate{Name: spiffeTestName, HTTP: &v1alpha1.HTTPTrigger{URL: "https://t.example", TLS: tls}}
	}
	kafka := func(tls *v1alpha1.TLSConfig) *v1alpha1.TriggerTemplate {
		return &v1alpha1.TriggerTemplate{Name: spiffeTestName, Kafka: &v1alpha1.KafkaTrigger{URL: "k:9093", Topic: "t", Payload: payload(), TLS: tls}}
	}
	nats := func(tls *v1alpha1.TLSConfig) *v1alpha1.TriggerTemplate {
		return &v1alpha1.TriggerTemplate{Name: spiffeTestName, NATS: &v1alpha1.NATSTrigger{URL: "n:4222", Subject: "s", Payload: payload(), TLS: tls}}
	}

	for name, build := range map[string]func(*v1alpha1.TLSConfig) *v1alpha1.TriggerTemplate{"http": http, "kafka": kafka, "nats": nats} {
		t.Run(name+" accepts a valid spiffe block", func(t *testing.T) {
			require.NoError(t, validateTriggerTemplate(build(spiffeTLS())))
		})
		t.Run(name+" rejects an invalid spiffe block", func(t *testing.T) {
			err := validateTriggerTemplate(build(badSpiffeTLS()))
			require.Error(t, err)
			assert.Contains(t, err.Error(), "socketPath")
		})
		t.Run(name+" rejects spiffe next to a secret", func(t *testing.T) {
			tls := spiffeTLS()
			tls.CACertSecret = &corev1.SecretKeySelector{}
			require.Error(t, validateTriggerTemplate(build(tls)))
		})
	}
}

// Without spiffe, tls blocks keep the acceptance they had before. The shared
// TLS setup allows enabled with only one half of the client key pair.
func TestValidateTriggerTLSWithoutSpiffeIsUnchanged(t *testing.T) {
	tls := &v1alpha1.TLSConfig{Enabled: true, ClientKeySecret: &corev1.SecretKeySelector{}}
	tpl := &v1alpha1.TriggerTemplate{Name: spiffeTestName, HTTP: &v1alpha1.HTTPTrigger{URL: "https://t.example", TLS: tls}}
	require.NoError(t, validateTriggerTemplate(tpl))
	tpl = &v1alpha1.TriggerTemplate{Name: spiffeTestName, Kafka: &v1alpha1.KafkaTrigger{URL: "k:9093", Topic: "t", Payload: payload(), TLS: tls}}
	require.NoError(t, validateTriggerTemplate(tpl))
	tpl = &v1alpha1.TriggerTemplate{Name: spiffeTestName, NATS: &v1alpha1.NATSTrigger{URL: "n:4222", Subject: "s", Payload: payload(), TLS: tls}}
	require.NoError(t, validateTriggerTemplate(tpl))
}

func TestValidateTriggerPulsarRejectsSpiffe(t *testing.T) {
	tpl := &v1alpha1.TriggerTemplate{Name: spiffeTestName, Pulsar: &v1alpha1.PulsarTrigger{TLS: spiffeTLS()}}
	err := validateTriggerTemplate(tpl)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not supported")
}
