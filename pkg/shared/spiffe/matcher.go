// Package spiffe builds TLS configurations backed by SPIFFE X.509 SVIDs.
package spiffe

import (
	"crypto/x509"
	"fmt"
	"strings"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/spiffetls/tlsconfig"

	aev1 "github.com/argoproj/argo-events/pkg/apis/events/v1alpha1"
)

const (
	scheme   = "spiffe://"
	anyPath  = "**"
	wildcard = "*"
)

// pattern is one parsed peerSpiffeIds entry.
type pattern struct {
	raw         string
	trustDomain string
	segments    []string
}

// Matcher checks a SPIFFE ID against a list of peerSpiffeIds patterns.
type Matcher struct {
	patterns []pattern
}

// NewMatcher validates the block and compiles its peerSpiffeIds.
func NewMatcher(c *aev1.SPIFFEConfig) (*Matcher, error) {
	if err := aev1.ValidateSPIFFEConfig(c); err != nil {
		return nil, err
	}
	m := &Matcher{}
	for _, entry := range c.PeerSpiffeIDs {
		rest := strings.TrimSuffix(strings.TrimPrefix(entry, scheme), "/")
		td, path, _ := strings.Cut(rest, "/")
		m.patterns = append(m.patterns, pattern{raw: entry, trustDomain: td, segments: split(path)})
	}
	return m, nil
}

// Match reports whether the SPIFFE ID matches any entry. The whole ID must match.
func (m *Matcher) Match(id spiffeid.ID) bool {
	td := id.TrustDomain().Name()
	segments := split(strings.TrimPrefix(id.Path(), "/"))
	for _, p := range m.patterns {
		if matchGlob(p.trustDomain, td) && matchSegments(p.segments, segments) {
			return true
		}
	}
	return false
}

// Authorizer returns a go-spiffe authorizer that accepts only matching IDs.
func (m *Matcher) Authorizer() tlsconfig.Authorizer {
	return func(id spiffeid.ID, _ [][]*x509.Certificate) error {
		if !m.Match(id) {
			return fmt.Errorf("unexpected peer SPIFFE ID %q", id)
		}
		return nil
	}
}

func split(path string) []string {
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

// matchSegments matches ID segments against pattern segments. A pattern
// segment of "**" matches zero or more whole segments. It fills a table
// bottom up, so repeated "**" cannot make the match slow.
func matchSegments(pat, segs []string) bool {
	// ok[i][j] is true when pat[i:] matches segs[j:].
	ok := make([][]bool, len(pat)+1)
	for i := range ok {
		ok[i] = make([]bool, len(segs)+1)
	}
	ok[len(pat)][len(segs)] = true
	for i := len(pat) - 1; i >= 0; i-- {
		for j := len(segs); j >= 0; j-- {
			if pat[i] == anyPath {
				ok[i][j] = ok[i+1][j] || (j < len(segs) && ok[i][j+1])
				continue
			}
			ok[i][j] = j < len(segs) && matchGlob(pat[i], segs[j]) && ok[i+1][j+1]
		}
	}
	return ok[0][0]
}

// matchGlob matches s against p, where "*" matches any run of characters.
// Neither string holds "/", because callers split on it first.
func matchGlob(p, s string) bool {
	parts := strings.Split(p, wildcard)
	if len(parts) == 1 {
		return p == s
	}
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, mid := range parts[1 : len(parts)-1] {
		i := strings.Index(s, mid)
		if i < 0 {
			return false
		}
		s = s[i+len(mid):]
	}
	return strings.HasSuffix(s, last)
}
