package spiffe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	aev1 "github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
)

const testTrustDomain = "td.test"

// testCA signs SVIDs for one trust domain.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCA{cert: cert, key: key}
}

func (ca *testCA) svid(t *testing.T, id string) *x509svid.SVID {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	u, err := url.Parse(id)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		URIs:         []*url.URL{u},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	s, err := x509svid.ParseRaw(der, keyDER)
	require.NoError(t, err)
	return s
}

// fakeSource stands in for the Workload API. It can rotate its SVID.
type fakeSource struct {
	mu     sync.Mutex
	svid   *x509svid.SVID
	bundle *x509bundle.Bundle
}

func (f *fakeSource) GetX509SVID() (*x509svid.SVID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.svid, nil
}

func (f *fakeSource) GetX509BundleForTrustDomain(td spiffeid.TrustDomain) (*x509bundle.Bundle, error) {
	return f.bundle.GetX509BundleForTrustDomain(td)
}

func (f *fakeSource) rotate(s *x509svid.SVID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.svid = s
}

func useFakeSource(t *testing.T, socketPath string, src x509Source) {
	t.Helper()
	orig := newSource
	newSource = func(context.Context, string) (x509Source, error) { return src, nil }
	sourcesMu.Lock()
	delete(sources, socketPath)
	sourcesMu.Unlock()
	t.Cleanup(func() {
		newSource = orig
		sourcesMu.Lock()
		delete(sources, socketPath)
		sourcesMu.Unlock()
	})
}

// serve starts a TLS server that requires a client SVID and reports its ID.
func serve(t *testing.T, ca *testCA, serverID string) (addr string, clientIDs <-chan string) {
	t.Helper()
	td := spiffeid.RequireTrustDomainFromString(testTrustDomain)
	src := &fakeSource{svid: ca.svid(t, serverID), bundle: x509bundle.FromX509Authorities(td, []*x509.Certificate{ca.cert})}
	l, err := tls.Listen("tcp", "127.0.0.1:0", tlsconfig.MTLSServerConfig(src, src, tlsconfig.AuthorizeAny()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	ids := make(chan string, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := c.(*tls.Conn)
				if tc.Handshake() != nil {
					return
				}
				id, err := x509svid.IDFromCert(tc.ConnectionState().PeerCertificates[0])
				if err == nil {
					ids <- id.String()
				}
				_, _ = c.Write([]byte("ok"))
			}()
		}
	}()
	return l.Addr().String(), ids
}

func recvID(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case id := <-ch:
		return id
	case <-time.After(5 * time.Second):
		t.Fatal("server did not see a client ID")
		return ""
	}
}

func dial(addr string, cfg *tls.Config) error {
	d := &net.Dialer{Timeout: 5 * time.Second}
	c, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		return err
	}
	defer c.Close()
	buf := make([]byte, 2)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, err = c.Read(buf)
	return err
}

func TestClientTLSConfigHandshake(t *testing.T) {
	const sock = "/handshake.sock"
	ca := newTestCA(t)
	td := spiffeid.RequireTrustDomainFromString(testTrustDomain)
	client := &fakeSource{
		svid:   ca.svid(t, "spiffe://td.test/sa/client"),
		bundle: x509bundle.FromX509Authorities(td, []*x509.Certificate{ca.cert}),
	}
	useFakeSource(t, sock, client)
	addr, clientIDs := serve(t, ca, "spiffe://td.test/sa/kafka")

	cfg := func(peer string) *tls.Config {
		c, err := ClientTLSConfig(&aev1.SPIFFEConfig{SocketPath: sock, PeerSpiffeIDs: []string{peer}})
		require.NoError(t, err)
		return c
	}

	t.Run("matching server", func(t *testing.T) {
		require.NoError(t, dial(addr, cfg("spiffe://*/sa/kafka")))
		assert.Equal(t, "spiffe://td.test/sa/client", recvID(t, clientIDs))
	})
	t.Run("other server ID is refused", func(t *testing.T) {
		err := dial(addr, cfg("spiffe://*/sa/temporal"))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unexpected peer SPIFFE ID")
	})
	t.Run("server signed by an untrusted CA is refused", func(t *testing.T) {
		other := newTestCA(t)
		badAddr, _ := serve(t, other, "spiffe://td.test/sa/kafka")
		// The ID matches the pattern, but the chain is not in our bundle.
		require.Error(t, dial(badAddr, cfg("spiffe://*/sa/kafka")))
	})
	t.Run("a trust domain wildcard does not skip chain verification", func(t *testing.T) {
		other := newTestCA(t)
		badAddr, _ := serve(t, other, "spiffe://evil.test/sa/kafka")
		require.Error(t, dial(badAddr, cfg("spiffe://*/**/sa/kafka")))
	})
	t.Run("session cache stays off so every handshake is authorized", func(t *testing.T) {
		assert.Nil(t, cfg("spiffe://*/sa/kafka").ClientSessionCache)
	})
	t.Run("rotated SVID is used on the next connection", func(t *testing.T) {
		c := cfg("spiffe://*/sa/kafka")
		client.rotate(ca.svid(t, "spiffe://td.test/sa/client-rotated"))
		require.NoError(t, dial(addr, c))
		assert.Equal(t, "spiffe://td.test/sa/client-rotated", recvID(t, clientIDs))
	})
}

func TestSourceIsSharedPerSocket(t *testing.T) {
	const sock = "/shared.sock"
	calls := 0
	orig := newSource
	t.Cleanup(func() {
		newSource = orig
		sourcesMu.Lock()
		delete(sources, sock)
		sourcesMu.Unlock()
	})
	newSource = func(context.Context, string) (x509Source, error) {
		calls++
		return &fakeSource{}, nil
	}
	a, err := sourceFor(sock)
	require.NoError(t, err)
	b, err := sourceFor(sock)
	require.NoError(t, err)
	assert.Same(t, a, b)
	assert.Equal(t, 1, calls)
}

func TestClientTLSConfigInvalid(t *testing.T) {
	_, err := ClientTLSConfig(&aev1.SPIFFEConfig{SocketPath: "/s.sock"})
	assert.Error(t, err)
}

func TestSourceFailureIsNotCached(t *testing.T) {
	const sock = "/retry.sock"
	orig := newSource
	t.Cleanup(func() {
		newSource = orig
		sourcesMu.Lock()
		delete(sources, sock)
		sourcesMu.Unlock()
	})
	calls := 0
	newSource = func(context.Context, string) (x509Source, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("agent not ready")
		}
		return &fakeSource{}, nil
	}
	_, err := sourceFor(sock)
	require.ErrorContains(t, err, "agent not ready")
	_, err = sourceFor(sock)
	require.NoError(t, err)
	assert.Equal(t, 2, calls)
}

func TestSlowSocketDoesNotBlockOthers(t *testing.T) {
	const slow, fast = "/slow.sock", "/fast.sock"
	orig := newSource
	t.Cleanup(func() {
		newSource = orig
		sourcesMu.Lock()
		delete(sources, slow)
		delete(sources, fast)
		sourcesMu.Unlock()
	})
	release := make(chan struct{})
	started := make(chan struct{})
	newSource = func(_ context.Context, path string) (x509Source, error) {
		if path == slow {
			close(started)
			<-release
		}
		return &fakeSource{}, nil
	}
	done := make(chan error, 1)
	go func() {
		_, err := sourceFor(slow)
		done <- err
	}()
	<-started
	_, err := sourceFor(fast)
	require.NoError(t, err, "a second socket must not wait for the slow one")
	close(release)
	require.NoError(t, <-done)
}

func TestSourceForConcurrentCallsShareOneSource(t *testing.T) {
	const sock = "/concurrent.sock"
	orig := newSource
	t.Cleanup(func() {
		newSource = orig
		sourcesMu.Lock()
		delete(sources, sock)
		sourcesMu.Unlock()
	})
	var calls atomic.Int32
	newSource = func(context.Context, string) (x509Source, error) {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		return &fakeSource{}, nil
	}
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := sourceFor(sock)
			assert.NoError(t, err)
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), calls.Load())
}
