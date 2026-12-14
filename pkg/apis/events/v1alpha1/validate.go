package v1alpha1

import (
	fmt "fmt"
	"strings"
)

const spiffeIDScheme = "spiffe://"

// validSPIFFEChars reports whether s only has characters allowed in a SPIFFE ID, plus "*".
// Trust domains are lower case. Path segments may also have upper case letters.
func validSPIFFEChars(s string, allowUpper bool) bool {
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_', r == '*':
		case allowUpper && r >= 'A' && r <= 'Z':
		default:
			return false
		}
	}
	return true
}

// ValidateSPIFFEConfig validates a SPIFFE block.
func ValidateSPIFFEConfig(c *SPIFFEConfig) error {
	if c == nil {
		return fmt.Errorf("invalid tls config, spiffe is nil")
	}
	if !strings.HasPrefix(c.SocketPath, "/") {
		return fmt.Errorf("invalid tls config, spiffe.socketPath must be an absolute path")
	}
	if len(c.PeerSpiffeIDs) == 0 {
		return fmt.Errorf("invalid tls config, spiffe.peerSpiffeIds needs at least one entry")
	}
	for _, id := range c.PeerSpiffeIDs {
		if !strings.HasPrefix(id, spiffeIDScheme) {
			return fmt.Errorf("invalid tls config, spiffe.peerSpiffeIds entry %q must start with %s", id, spiffeIDScheme)
		}
		trustDomain, path, _ := strings.Cut(strings.TrimPrefix(id, spiffeIDScheme), "/")
		if trustDomain == "" {
			return fmt.Errorf("invalid tls config, spiffe.peerSpiffeIds entry %q needs a trust domain", id)
		}
		if !validSPIFFEChars(trustDomain, false) {
			return fmt.Errorf("invalid tls config, spiffe.peerSpiffeIds entry %q has invalid characters in the trust domain", id)
		}
		if strings.Contains(trustDomain, "**") {
			return fmt.Errorf("invalid tls config, spiffe.peerSpiffeIds entry %q cannot use ** in the trust domain, use *", id)
		}
		if strings.Trim(path, "*/") == "" {
			return fmt.Errorf("invalid tls config, spiffe.peerSpiffeIds entry %q needs a literal part after the trust domain", id)
		}
		for _, seg := range strings.Split(strings.TrimSuffix(path, "/"), "/") {
			if seg == "" {
				return fmt.Errorf("invalid tls config, spiffe.peerSpiffeIds entry %q has an empty path segment", id)
			}
			if seg == "." || seg == ".." || !validSPIFFEChars(seg, true) {
				return fmt.Errorf("invalid tls config, spiffe.peerSpiffeIds entry %q has an invalid path segment %q", id, seg)
			}
			if strings.Contains(seg, "**") && seg != "**" {
				return fmt.Errorf("invalid tls config, spiffe.peerSpiffeIds entry %q uses ** inside a segment, ** must be a whole segment", id)
			}
		}
	}
	return nil
}

// ValidateTLSConfig validates a TLS configuration.
func ValidateTLSConfig(tlsConfig *TLSConfig) error {
	if tlsConfig == nil {
		return nil
	}

	if tlsConfig.Spiffe != nil {
		if tlsConfig.Enabled || tlsConfig.InsecureSkipVerify || tlsConfig.CACertSecret != nil || tlsConfig.ClientCertSecret != nil || tlsConfig.ClientKeySecret != nil {
			return fmt.Errorf("invalid tls config, spiffe cannot be combined with caCertSecret, clientCertSecret, clientKeySecret, enabled or insecureSkipVerify")
		}
		return ValidateSPIFFEConfig(tlsConfig.Spiffe)
	}

	if tlsConfig.InsecureSkipVerify {
		return nil
	}

	var caCertSet, clientCertSet, clientKeySet bool

	if tlsConfig.CACertSecret != nil {
		caCertSet = true
	}

	if tlsConfig.ClientCertSecret != nil {
		clientCertSet = true
	}

	if tlsConfig.ClientKeySecret != nil {
		clientKeySet = true
	}

	if !caCertSet && !clientCertSet && !clientKeySet && !tlsConfig.Enabled {
		return fmt.Errorf("invalid tls config, please configure either caCertSecret, or clientCertSecret and clientKeySecret, or both")
	}

	if (clientCertSet || clientKeySet) && (!clientCertSet || !clientKeySet) {
		return fmt.Errorf("invalid tls config, both clientCertSecret and clientKeySecret need to be configured")
	}
	return nil
}

func ValidateBasicAuth(auth *BasicAuth) error {
	if auth == nil {
		return nil
	}
	if auth.Username == nil {
		return fmt.Errorf("username missing")
	}
	if auth.Password == nil {
		return fmt.Errorf("password missing")
	}
	return nil
}

func ValidateSASLConfig(saslConfig *SASLConfig) error {
	if saslConfig == nil {
		return nil
	}

	switch saslConfig.Mechanism {
	case "", "PLAIN", "OAUTHBEARER", "SCRAM-SHA-256", "SCRAM-SHA-512", "GSSAPI":
	default:
		return fmt.Errorf("invalid sasl config. Possible values for SASL Mechanism are `OAUTHBEARER`, `PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512` and `GSSAPI`")
	}

	// user and password must both be set
	if saslConfig.UserSecret == nil || saslConfig.PasswordSecret == nil {
		return fmt.Errorf("invalid sasl config, both userSecret and passwordSecret must be defined")
	}

	return nil
}

func ValidateEventSource(eventSource *EventSource) error {
	if eventSource == nil {
		return fmt.Errorf("event source can't be nil")
	}
	return nil
}
