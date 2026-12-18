package spiffe

import (
	"crypto/tls"
	"crypto/x509"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	aev1 "github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
)

const (
	idWorkloadOld = "spiffe://td.test/sa/workload-old"
	idWorkloadNew = "spiffe://td.test/sa/workload-new"
	idPeer        = "spiffe://td.test/sa/peer"
	rotateWait    = 10 * time.Second
)

// fakeWorkloadAPI is a Workload API server on a Unix socket. It streams the
// current SVID, and streams again each time set is called, as the SPIRE
// agent does when it rotates an SVID.
type fakeWorkloadAPI struct {
	workload.UnimplementedSpiffeWorkloadAPIServer

	mu      sync.Mutex
	current *workload.X509SVIDResponse
	changed chan struct{}
}

func newFakeWorkloadAPI(t *testing.T, ca *testCA, first *x509svid.SVID) (socketPath string, api *fakeWorkloadAPI) {
	t.Helper()
	// A short path: Unix socket paths are limited to about 100 bytes.
	dir, err := os.MkdirTemp("", "wl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socketPath = filepath.Join(dir, "a.sock")

	api = &fakeWorkloadAPI{changed: make(chan struct{})}
	api.set(t, ca, first)

	l, err := net.Listen("unix", socketPath)
	require.NoError(t, err)
	srv := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(srv, api)
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(srv.Stop)
	return socketPath, api
}

// set replaces the SVID and wakes every open stream.
func (a *fakeWorkloadAPI) set(t *testing.T, ca *testCA, s *x509svid.SVID) {
	t.Helper()
	certDER, keyDER, err := s.MarshalRaw()
	require.NoError(t, err)
	resp := &workload.X509SVIDResponse{Svids: []*workload.X509SVID{{
		SpiffeId:    s.ID.String(),
		X509Svid:    certDER,
		X509SvidKey: keyDER,
		Bundle:      ca.cert.Raw,
	}}}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.current = resp
	close(a.changed)
	a.changed = make(chan struct{})
}

func (a *fakeWorkloadAPI) FetchX509SVID(_ *workload.X509SVIDRequest, stream grpc.ServerStreamingServer[workload.X509SVIDResponse]) error {
	for {
		a.mu.Lock()
		resp, changed := a.current, a.changed
		a.mu.Unlock()
		if err := stream.Send(resp); err != nil {
			return err
		}
		select {
		case <-changed:
		case <-stream.Context().Done():
			return nil
		}
	}
}

// useRealSource makes the code under test open a real X509Source on the fake
// Workload API. It clears the per-socket cache before and after.
func useRealSource(t *testing.T, socketPath string) {
	t.Helper()
	reset := func() {
		sourcesMu.Lock()
		defer sourcesMu.Unlock()
		if e := sources[socketPath]; e != nil && e.src != nil {
			if c, ok := e.src.(*workloadapi.X509Source); ok {
				_ = c.Close()
			}
		}
		delete(sources, socketPath)
	}
	reset()
	t.Cleanup(reset)
}

// waitForSVID blocks until the source holds the SVID with this ID. The
// source is updated by the stream, so this is how a test knows the rotation
// has arrived.
func waitForSVID(t *testing.T, socketPath, id string) {
	t.Helper()
	s, err := sourceFor(socketPath)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		cur, err := s.GetX509SVID()
		return err == nil && cur.ID.String() == id
	}, rotateWait, 10*time.Millisecond, "source never rotated to %s", id)
}

func trustBundle(ca *testCA) *x509bundle.Bundle {
	return x509bundle.FromX509Authorities(spiffeid.RequireTrustDomainFromString(testTrustDomain), []*x509.Certificate{ca.cert})
}

// openConn dials and finishes the handshake. The caller closes it.
func openConn(t *testing.T, addr string, cfg *tls.Config) *tls.Conn {
	t.Helper()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func serverIDSeenBy(t *testing.T, c *tls.Conn) string {
	t.Helper()
	id, err := x509svid.IDFromCert(c.ConnectionState().PeerCertificates[0])
	require.NoError(t, err)
	return id.String()
}

func readOK(t *testing.T, c *tls.Conn) {
	t.Helper()
	buf := make([]byte, 2)
	require.NoError(t, c.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err := c.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, "ok", string(buf))
}

// The dialing side must present the new SVID on new connections after the
// agent rotates it. The same tls.Config is used throughout, as a long-lived
// client would, and the open connection must survive.
func TestClientRotationWithoutRestart(t *testing.T) {
	ca := newTestCA(t)
	sock, api := newFakeWorkloadAPI(t, ca, ca.svid(t, idWorkloadOld))
	useRealSource(t, sock)
	addr, clientIDs := serve(t, ca, idPeer)

	cfg, err := ClientTLSConfig(&aev1.SPIFFEConfig{SocketPath: sock, PeerSpiffeIDs: []string{idPeer}})
	require.NoError(t, err)

	before := openConn(t, addr, cfg)
	assert.Equal(t, idWorkloadOld, recvID(t, clientIDs))

	// A copy of what a config that cached the certificate would do.
	oldSVID, err := mustSource(t, sock).GetX509SVID()
	require.NoError(t, err)
	cached := tlsconfig.MTLSClientConfig(&fakeSource{svid: oldSVID, bundle: trustBundle(ca)}, trustBundle(ca), tlsconfig.AuthorizeAny())

	api.set(t, ca, ca.svid(t, idWorkloadNew))
	waitForSVID(t, sock, idWorkloadNew)

	t.Run("a new connection presents the new SVID", func(t *testing.T) {
		after := openConn(t, addr, cfg)
		assert.Equal(t, idWorkloadNew, recvID(t, clientIDs))
		readOK(t, after)
	})
	t.Run("the connection opened before the rotation still works", func(t *testing.T) {
		readOK(t, before)
	})
	t.Run("a config that cached the SVID would still present the old one", func(t *testing.T) {
		// This is the failure the tests above guard against.
		openConn(t, addr, cached)
		assert.Equal(t, idWorkloadOld, recvID(t, clientIDs))
	})
}

// The accepting side must present the new SVID to new callers after rotation.
func TestServerRotationWithoutRestart(t *testing.T) {
	ca := newTestCA(t)
	sock, api := newFakeWorkloadAPI(t, ca, ca.svid(t, idWorkloadOld))
	useRealSource(t, sock)

	cfg, err := ServerTLSConfig(&aev1.SPIFFEConfig{SocketPath: sock, PeerSpiffeIDs: []string{idPeer}})
	require.NoError(t, err)
	addr, _ := listenServer(t, cfg)

	caller := &fakeSource{svid: ca.svid(t, idPeer), bundle: trustBundle(ca)}
	callerCfg := tlsconfig.MTLSClientConfig(caller, caller, tlsconfig.AuthorizeAny())

	before := openConn(t, addr, callerCfg)
	assert.Equal(t, idWorkloadOld, serverIDSeenBy(t, before))

	oldSVID, err := mustSource(t, sock).GetX509SVID()
	require.NoError(t, err)
	cached := tlsconfig.MTLSServerConfig(&fakeSource{svid: oldSVID, bundle: trustBundle(ca)}, trustBundle(ca), tlsconfig.AuthorizeAny())

	api.set(t, ca, ca.svid(t, idWorkloadNew))
	waitForSVID(t, sock, idWorkloadNew)

	t.Run("a new connection gets the new SVID", func(t *testing.T) {
		after := openConn(t, addr, callerCfg)
		assert.Equal(t, idWorkloadNew, serverIDSeenBy(t, after))
		readOK(t, after)
	})
	t.Run("the connection opened before the rotation still works", func(t *testing.T) {
		readOK(t, before)
	})
	t.Run("a config that cached the SVID would still present the old one", func(t *testing.T) {
		oldAddr, _ := listenServer(t, cached)
		assert.Equal(t, idWorkloadOld, serverIDSeenBy(t, openConn(t, oldAddr, callerCfg)))
	})
}

// The caller list is still enforced after a rotation.
func TestRotationKeepsPeerCheck(t *testing.T) {
	ca := newTestCA(t)
	sock, api := newFakeWorkloadAPI(t, ca, ca.svid(t, idWorkloadOld))
	useRealSource(t, sock)
	addr, _ := serve(t, ca, "spiffe://td.test/sa/stranger")

	cfg, err := ClientTLSConfig(&aev1.SPIFFEConfig{SocketPath: sock, PeerSpiffeIDs: []string{idPeer}})
	require.NoError(t, err)

	api.set(t, ca, ca.svid(t, idWorkloadNew))
	waitForSVID(t, sock, idWorkloadNew)

	err = dial(addr, cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unexpected peer SPIFFE ID")
}

func mustSource(t *testing.T, sock string) x509Source {
	t.Helper()
	s, err := sourceFor(sock)
	require.NoError(t, err)
	return s
}
