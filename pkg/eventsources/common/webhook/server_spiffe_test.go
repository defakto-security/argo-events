package webhook

import (
	"crypto/tls"
	"errors"
	"net/http"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	aev1 "github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
)

const (
	testPort = "12999"
	nameOne  = "one"
	nameTwo  = "two"
)

type fakeRouter struct{ route *Route }

func (f *fakeRouter) GetRoute() *Route                               { return f.route }
func (f *fakeRouter) HandleRoute(http.ResponseWriter, *http.Request) {}
func (f *fakeRouter) PostActivate() error                            { return nil }
func (f *fakeRouter) PostInactivate() error                          { return nil }

func spiffeRouter(ids ...string) *fakeRouter {
	return &fakeRouter{route: &Route{
		Logger: zap.NewNop().Sugar(),
		Context: &aev1.WebhookContext{
			Endpoint: "/x", Port: testPort,
			TLS: &aev1.TLSConfig{Spiffe: &aev1.SPIFFEConfig{SocketPath: "/s.sock", PeerSpiffeIDs: ids}},
		},
	}}
}

func plainRouter() *fakeRouter {
	return &fakeRouter{route: &Route{
		Logger:  zap.NewNop().Sugar(),
		Context: &aev1.WebhookContext{Endpoint: "/x", Port: testPort},
	}}
}

func stubTLS(t *testing.T, err error) {
	t.Helper()
	orig := serverTLSConfig
	serverTLSConfig = func(*aev1.SPIFFEConfig) (*tls.Config, error) { return &tls.Config{}, err }
	t.Cleanup(func() { serverTLSConfig = orig })
}

// portStartedAs returns a controller whose port was already started with the given rules.
func portStartedAs(sig string) *Controller {
	c := NewController()
	c.ActiveServerHandlers[testPort] = mux.NewRouter()
	c.ServerSpiffeSignatures = map[string]string{testPort: sig}
	return c
}

// prepared builds the route's TLS config the way activateRoute does.
func prepared(t *testing.T, r *fakeRouter) *fakeRouter {
	t.Helper()
	require.NoError(t, buildSpiffeTLS(r.route))
	return r
}

func TestStartServerSpiffePortRules(t *testing.T) {
	stubTLS(t, nil)
	a := spiffeSignature(spiffeRouter("spiffe://*/sa/a").route.Context)

	t.Run("spiffe route on a plain port is refused", func(t *testing.T) {
		assert.Error(t, startServer(prepared(t, spiffeRouter("spiffe://*/sa/a")), portStartedAs("")))
	})
	t.Run("plain route on a spiffe port is refused", func(t *testing.T) {
		assert.Error(t, startServer(prepared(t, plainRouter()), portStartedAs(a)))
	})
	t.Run("different caller list is refused", func(t *testing.T) {
		assert.Error(t, startServer(prepared(t, spiffeRouter("spiffe://*/sa/b")), portStartedAs(a)))
	})
	t.Run("same caller list shares the port", func(t *testing.T) {
		assert.NoError(t, startServer(prepared(t, spiffeRouter("spiffe://*/sa/a")), portStartedAs(a)))
	})
	t.Run("order of the list does not matter", func(t *testing.T) {
		first := spiffeSignature(spiffeRouter("spiffe://*/sa/a", "spiffe://*/sa/b").route.Context)
		assert.NoError(t, startServer(prepared(t, spiffeRouter("spiffe://*/sa/b", "spiffe://*/sa/a")), portStartedAs(first)))
	})
}

func TestBuildSpiffeTLSFailure(t *testing.T) {
	stubTLS(t, errors.New("no workload api"))
	c := NewController()
	r := spiffeRouter("spiffe://*/sa/a")
	require.Error(t, activateRoute(r, c))
	assert.Empty(t, c.ActiveServerHandlers, "a failed route must not claim the port")
	assert.Empty(t, c.RouteActivateChan, "a failed route must not ask for activation")
}

func TestStartServerNeedsBuiltConfig(t *testing.T) {
	stubTLS(t, nil)
	assert.Error(t, startServer(spiffeRouter("spiffe://*/sa/a"), NewController()))
}

func TestValidateRouteChecksTLS(t *testing.T) {
	r := spiffeRouter().route // empty peerSpiffeIds
	r.StartCh = make(chan struct{})
	r.EventSourceName, r.EventName = "es", "ev"
	assert.Error(t, validateRoute(r))
}

func TestValidateSharedPorts(t *testing.T) {
	ctx := func(port string, ids ...string) *aev1.WebhookContext {
		c := &aev1.WebhookContext{Endpoint: "/x", Port: port}
		if len(ids) > 0 {
			c.TLS = &aev1.TLSConfig{Spiffe: &aev1.SPIFFEConfig{SocketPath: "/s.sock", PeerSpiffeIDs: ids}}
		}
		return c
	}
	a, b := "spiffe://*/sa/a", "spiffe://*/sa/b"
	assert.NoError(t, ValidateSharedPorts(map[string]*aev1.WebhookContext{nameOne: ctx("1", a), nameTwo: ctx("1", a)}))
	assert.NoError(t, ValidateSharedPorts(map[string]*aev1.WebhookContext{nameOne: ctx("1", a), nameTwo: ctx("2", b)}))
	assert.NoError(t, ValidateSharedPorts(map[string]*aev1.WebhookContext{nameOne: ctx("1"), nameTwo: ctx("1")}))
	assert.Error(t, ValidateSharedPorts(map[string]*aev1.WebhookContext{nameOne: ctx("1", a), nameTwo: ctx("1", b)}))
	assert.Error(t, ValidateSharedPorts(map[string]*aev1.WebhookContext{nameOne: ctx("1", a), nameTwo: ctx("1")}))
}
