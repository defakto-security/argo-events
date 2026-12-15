package spiffe

import (
	"context"
	"crypto/tls"
	"fmt"
	"sync"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"

	aev1 "github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
)

// sourceTimeout bounds the wait for the first SVID from the Workload API.
const sourceTimeout = 30 * time.Second

// x509Source holds our SVID and the trust bundles. It updates itself when the
// Workload API rotates them.
type x509Source interface {
	x509svid.Source
	x509bundle.Source
}

var (
	sourcesMu sync.Mutex
	sources   = map[string]x509Source{}

	// newSource opens a source on a Workload API socket. Tests replace it.
	newSource = func(ctx context.Context, socketPath string) (x509Source, error) {
		return workloadapi.NewX509Source(ctx,
			workloadapi.WithClientOptions(workloadapi.WithAddr("unix://"+socketPath)))
	}
)

// sourceFor returns the one source for a socket path in this process. It
// opens the source on first use.
func sourceFor(socketPath string) (x509Source, error) {
	sourcesMu.Lock()
	defer sourcesMu.Unlock()
	if s, ok := sources[socketPath]; ok {
		return s, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), sourceTimeout)
	defer cancel()
	s, err := newSource(ctx, socketPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open the SPIFFE Workload API at %s: %w", socketPath, err)
	}
	sources[socketPath] = s
	return s, nil
}

// ClientTLSConfig returns a mutual TLS config. It presents our SVID and only
// accepts a server whose ID matches peerSpiffeIds. Rotated SVIDs are used
// for each new connection.
func ClientTLSConfig(c *aev1.SPIFFEConfig) (*tls.Config, error) {
	m, err := NewMatcher(c)
	if err != nil {
		return nil, err
	}
	s, err := sourceFor(c.SocketPath)
	if err != nil {
		return nil, err
	}
	return tlsconfig.MTLSClientConfig(s, s, m.Authorizer()), nil
}
