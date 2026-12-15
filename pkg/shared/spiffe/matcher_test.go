package spiffe

import (
	"strings"
	"testing"
	"time"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	aev1 "github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
)

// Values the tests repeat.
const (
	testSock   = "/s.sock"
	patFoo     = "spiffe://td/sa/foo"
	patSubName = "spiffe://*/sa/*-sub-name"
	patCluster = "spiffe://*/sa/foo/**/cluster/bar/**"
	patKafka   = "spiffe://*/sa/kafka"
)

func TestMatcher(t *testing.T) {
	const sock = "/spire-agent.sock"
	tests := []struct {
		name    string
		pattern string
		id      string
		want    bool
	}{
		{"exact", patFoo, patFoo, true},
		{"exact other", patFoo, "spiffe://td/sa/bar", false},
		{"exact is not a prefix", patFoo, "spiffe://td/sa/foo/x", false},
		{"trailing slash ignored", "spiffe://td/sa/foo/", patFoo, true},
		{"wildcard trust domain", "spiffe://*/sa/foo", "spiffe://corp.defakto.security/sa/foo", true},
		{"partial trust domain", "spiffe://*.internal.tld/sa/foo", "spiffe://a.internal.tld/sa/foo", true},
		{"partial trust domain miss", "spiffe://*.internal.tld/sa/foo", "spiffe://other.tld/sa/foo", false},
		{"star in one segment", patSubName, "spiffe://d/sa/one-sub-name", true},
		{"star does not cross slash", patSubName, "spiffe://d/sa/steve/cluster/two-sub-name", false},
		{"star needs the suffix", patSubName, "spiffe://d/sa/one-sub-names", false},
		{"star in the middle", "spiffe://d/sa/a*c", "spiffe://d/sa/abbc", true},
		{"star matches empty", "spiffe://d/sa/a*c", "spiffe://d/sa/ac", true},
		{"two stars in a segment", "spiffe://d/sa/a*b*c", "spiffe://d/sa/aXbYc", true},
		{"two stars out of order", "spiffe://d/sa/a*b*c", "spiffe://d/sa/acb", false},
		{"double star zero segments", patCluster, "spiffe://trustdomain/sa/foo/cluster/bar", true},
		{"double star many segments", patCluster, "spiffe://domain/sa/foo/service/baz/cluster/bar/component/qux", true},
		{"double star then literal miss", patCluster, "spiffe://domain/sa/foo/cluster/bars", false},
		{"double star at end matches nothing", "spiffe://d/sa/foo/**", "spiffe://d/sa/foo", true},
		{"double star at end matches rest", "spiffe://d/sa/foo/**", "spiffe://d/sa/foo/a/b", true},
		{"example corp", "spiffe://*/**/ns/temporal/sa/temporal-server/**", "spiffe://shadow.defakto.security/corp-eks-01/ns/temporal/sa/temporal-server/component/frontend-tls", true},
		{"example other namespace", "spiffe://*/**/ns/temporal/sa/temporal-server/**", "spiffe://corp.defakto.security/corp-eks-01/ns/build-actions/sa/build-actions", false},
		{"two double stars", "spiffe://d/**/a/**/b", "spiffe://d/x/a/y/a/z/b", true},
		{"two double stars miss", "spiffe://d/**/a/**/b", "spiffe://d/x/a/y/z", false},
		{"double star next to star", "spiffe://d/**/*-x", "spiffe://d/a/b/c-x", true},
		{"double star next to star miss", "spiffe://d/**/*-x", "spiffe://d/a/b/c-y", false},
		{"path is case sensitive", "spiffe://d/sa/Foo", "spiffe://d/sa/foo", false},
		{"no path", patFoo, "spiffe://td", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := NewMatcher(&aev1.SPIFFEConfig{SocketPath: sock, PeerSpiffeIDs: []string{tt.pattern}})
			require.NoError(t, err)
			assert.Equal(t, tt.want, m.Match(spiffeid.RequireFromString(tt.id)))
		})
	}
}

func TestMatcherAnyEntry(t *testing.T) {
	m, err := NewMatcher(&aev1.SPIFFEConfig{SocketPath: testSock, PeerSpiffeIDs: []string{"spiffe://a/sa/x", "spiffe://b/sa/y"}})
	require.NoError(t, err)
	assert.True(t, m.Match(spiffeid.RequireFromString("spiffe://b/sa/y")))
	assert.False(t, m.Match(spiffeid.RequireFromString("spiffe://a/sa/y")))
}

func TestNewMatcherInvalid(t *testing.T) {
	_, err := NewMatcher(&aev1.SPIFFEConfig{SocketPath: testSock})
	assert.Error(t, err, "an empty list must never mean any peer")
	_, err = NewMatcher(nil)
	assert.Error(t, err)
}

func TestAuthorizer(t *testing.T) {
	m, err := NewMatcher(&aev1.SPIFFEConfig{SocketPath: testSock, PeerSpiffeIDs: []string{"spiffe://td/sa/ok"}})
	require.NoError(t, err)
	az := m.Authorizer()
	assert.NoError(t, az(spiffeid.RequireFromString("spiffe://td/sa/ok"), nil))
	assert.Error(t, az(spiffeid.RequireFromString("spiffe://td/sa/no"), nil))
}

func TestMatcherManyDoubleStarsIsFast(t *testing.T) {
	m, err := NewMatcher(&aev1.SPIFFEConfig{
		SocketPath:    testSock,
		PeerSpiffeIDs: []string{"spiffe://d/**/a/**/a/**/a/**/a/**/a/**/a/**/a/**/b"},
	})
	require.NoError(t, err)
	id := "spiffe://d/" + strings.Repeat("a/", 60) + "c"
	start := time.Now()
	assert.False(t, m.Match(spiffeid.RequireFromString(id)))
	assert.Less(t, time.Since(start), time.Second)
}
