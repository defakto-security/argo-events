package spiffe

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/bundle/x509bundle"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	aev1 "github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
)

// listenServer serves with ServerTLSConfig and reports whether a request got through.
func listenServer(t *testing.T, cfg *tls.Config) (addr string, served <-chan struct{}) {
	t.Helper()
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = l.Close() })
	ch := make(chan struct{}, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if c.(*tls.Conn).Handshake() != nil {
					return
				}
				ch <- struct{}{}
				_, _ = c.Write([]byte("ok"))
			}()
		}
	}()
	return l.Addr().String(), ch
}

func TestServerTLSConfigHandshake(t *testing.T) {
	const sock = "/server.sock"
	ca := newTestCA(t)
	td := spiffeid.RequireTrustDomainFromString(testTrustDomain)
	bundle := x509bundle.FromX509Authorities(td, []*x509.Certificate{ca.cert})
	useFakeSource(t, sock, &fakeSource{svid: ca.svid(t, "spiffe://td.test/sa/server"), bundle: bundle})

	serverCfg, err := ServerTLSConfig(&aev1.SPIFFEConfig{SocketPath: sock, PeerSpiffeIDs: []string{"spiffe://*/sa/nginx-*"}})
	require.NoError(t, err)
	addr, served := listenServer(t, serverCfg)

	clientTo := func(id string) *tls.Config {
		src := &fakeSource{svid: ca.svid(t, id), bundle: bundle}
		return tlsconfig.MTLSClientConfig(src, src, tlsconfig.AuthorizeAny())
	}

	t.Run("allowed caller", func(t *testing.T) {
		require.NoError(t, dial(addr, clientTo("spiffe://td.test/sa/nginx-gw")))
		select {
		case <-served:
		case <-time.After(5 * time.Second):
			t.Fatal("request did not reach the server")
		}
	})
	t.Run("caller outside the list", func(t *testing.T) {
		require.Error(t, dial(addr, clientTo("spiffe://td.test/sa/other")))
		assert.Empty(t, served)
	})
	t.Run("caller with no certificate", func(t *testing.T) {
		src := &fakeSource{svid: ca.svid(t, "spiffe://td.test/sa/x"), bundle: bundle}
		cfg := tlsconfig.TLSClientConfig(src, tlsconfig.AuthorizeAny())
		require.Error(t, dial(addr, cfg))
		assert.Empty(t, served)
	})
}

func TestServerTLSConfigRejectsEmptyList(t *testing.T) {
	_, err := ServerTLSConfig(&aev1.SPIFFEConfig{SocketPath: testSock})
	require.Error(t, err)
}
