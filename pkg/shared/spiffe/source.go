package spiffe

import (
	"context"
	"crypto/tls"
	"fmt"
	"sync"
	"sync/atomic"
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

// entry is the cached source for one socket path. Its own lock covers the
// wait for the first SVID, so a slow socket does not block other sockets.
type entry struct {
	mu  sync.Mutex
	src x509Source
	// ready is set after src is. Ready reads it without taking mu, because mu
	// is held for the whole wait for the first SVID.
	ready atomic.Bool
}

var (
	sourcesMu sync.Mutex
	sources   = map[string]*entry{}

	// newSource opens a source on a Workload API socket. Tests replace it.
	newSource = func(ctx context.Context, socketPath string) (x509Source, error) {
		return workloadapi.NewX509Source(ctx,
			workloadapi.WithClientOptions(workloadapi.WithAddr("unix://"+socketPath)))
	}
)

// sourceFor returns the one source for a socket path in this process. It
// opens the source on first use. A failure is not cached, so the next call
// tries again.
//
// The timeout only bounds the wait for the first SVID. The source keeps
// updating after the context ends, so rotation is not affected.
func sourceFor(socketPath string) (x509Source, error) {
	sourcesMu.Lock()
	e, ok := sources[socketPath]
	if !ok {
		e = &entry{}
		sources[socketPath] = e
	}
	sourcesMu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.src != nil {
		return e.src, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), sourceTimeout)
	defer cancel()
	s, err := newSource(ctx, socketPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open the SPIFFE Workload API at %s: %w", socketPath, err)
	}
	e.src = s
	e.ready.Store(true)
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

// ServerTLSConfig returns a mutual TLS config for a server. It presents our
// SVID, requires a client certificate, and only accepts a client whose ID
// matches peerSpiffeIds. Rotated SVIDs are used for each new connection.
func ServerTLSConfig(c *aev1.SPIFFEConfig) (*tls.Config, error) {
	m, err := NewMatcher(c)
	if err != nil {
		return nil, err
	}
	s, err := sourceFor(c.SocketPath)
	if err != nil {
		return nil, err
	}
	return tlsconfig.MTLSServerConfig(s, s, m.Authorizer()), nil
}
