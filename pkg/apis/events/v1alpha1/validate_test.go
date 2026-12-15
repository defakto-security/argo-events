package v1alpha1

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	corev1 "k8s.io/api/core/v1"
)

func fakeTLSConfig(t *testing.T, insecureSkipVerify bool, enableTls bool) *TLSConfig {
	t.Helper()
	switch {
	case insecureSkipVerify == true:
		return &TLSConfig{InsecureSkipVerify: true}
	case enableTls == true:
		return &TLSConfig{Enabled: true}
	default:
		return &TLSConfig{
			CACertSecret: &corev1.SecretKeySelector{
				Key: "fake-key1",
				LocalObjectReference: corev1.LocalObjectReference{
					Name: "fake-name1",
				},
			},
			ClientCertSecret: &corev1.SecretKeySelector{
				Key: "fake-key2",
				LocalObjectReference: corev1.LocalObjectReference{
					Name: "fake-name2",
				},
			},
			ClientKeySecret: &corev1.SecretKeySelector{
				Key: "fake-key3",
				LocalObjectReference: corev1.LocalObjectReference{
					Name: "fake-name3",
				},
			},
		}
	}
}

func fakeSASLConfig(t *testing.T) *SASLConfig {
	t.Helper()
	return &SASLConfig{
		Mechanism: "PLAIN",

		UserSecret: &corev1.SecretKeySelector{
			Key: "fake-key1",
			LocalObjectReference: corev1.LocalObjectReference{
				Name: "user",
			},
		},
		PasswordSecret: &corev1.SecretKeySelector{
			Key: "fake-key2",
			LocalObjectReference: corev1.LocalObjectReference{
				Name: "password",
			},
		},
	}
}

func TestValidateTLSConfig(t *testing.T) {
	t.Run("test empty", func(t *testing.T) {
		c := &TLSConfig{}
		err := ValidateTLSConfig(c)
		assert.NotNil(t, err)
		assert.True(t, strings.Contains(err.Error(), "please configure either caCertSecret, or clientCertSecret and clientKeySecret, or both"))
	})

	t.Run("test nil", func(t *testing.T) {
		err := ValidateTLSConfig(nil)
		assert.Nil(t, err)
	})

	t.Run("test tls enabled", func(t *testing.T) {
		c := &TLSConfig{Enabled: true}
		err := ValidateTLSConfig(c)
		assert.Nil(t, err)
	})

	t.Run("test insecureSkipVerify true", func(t *testing.T) {
		c := &TLSConfig{InsecureSkipVerify: true}
		err := ValidateTLSConfig(c)
		assert.Nil(t, err)
	})

	t.Run("test clientKeySecret is set, clientCertSecret is empty", func(t *testing.T) {
		c := fakeTLSConfig(t, false, false)
		c.CACertSecret = nil
		c.ClientCertSecret = nil
		err := ValidateTLSConfig(c)
		assert.NotNil(t, err)
		assert.True(t, strings.Contains(err.Error(), "both clientCertSecret and clientKeySecret need to be configured"))
	})

	t.Run("test only caCertSecret is set", func(t *testing.T) {
		c := fakeTLSConfig(t, false, false)
		c.ClientCertSecret = nil
		c.ClientKeySecret = nil
		err := ValidateTLSConfig(c)
		assert.Nil(t, err)
	})

	t.Run("test clientCertSecret and clientKeySecret are set", func(t *testing.T) {
		c := fakeTLSConfig(t, false, false)
		c.CACertSecret = nil
		err := ValidateTLSConfig(c)
		assert.Nil(t, err)
	})

	t.Run("test all of 3 are set", func(t *testing.T) {
		c := fakeTLSConfig(t, false, true)
		err := ValidateTLSConfig(c)
		assert.Nil(t, err)
	})
}

func TestValidateSASLConfig(t *testing.T) {
	t.Run("test empty", func(t *testing.T) {
		s := &SASLConfig{}
		err := ValidateSASLConfig(s)
		assert.NotNil(t, err)
		assert.True(t, strings.Contains(err.Error(), "invalid sasl config, both userSecret and passwordSecret must be defined"))
	})

	t.Run("test invalid Mechanism is set", func(t *testing.T) {
		s := fakeSASLConfig(t)
		s.Mechanism = "INVALIDSTRING"
		err := ValidateSASLConfig(s)
		assert.NotNil(t, err)
		assert.True(t, strings.Contains(err.Error(), "invalid sasl config. Possible values for SASL Mechanism are `OAUTHBEARER`, `PLAIN`, `SCRAM-SHA-256`, `SCRAM-SHA-512` and `GSSAPI`"))
	})

	t.Run("test only User is set", func(t *testing.T) {
		s := fakeSASLConfig(t)
		s.PasswordSecret = nil
		err := ValidateSASLConfig(s)
		assert.NotNil(t, err)
	})

	t.Run("test only Password is set", func(t *testing.T) {
		s := fakeSASLConfig(t)
		s.UserSecret = nil
		err := ValidateSASLConfig(s)
		assert.NotNil(t, err)
	})

	t.Run("test all of 3 are set", func(t *testing.T) {
		s := fakeSASLConfig(t)
		err := ValidateSASLConfig(s)
		assert.Nil(t, err)
	})
}

// Error text the SPIFFE validation tests look for.
const (
	errPathSegment = "invalid path segment"
	errLiteralPart = "literal part"
)

func TestValidateSPIFFEConfig(t *testing.T) {
	const sock = "/spiffe-workload-api/spire-agent.sock"
	valid := []string{
		"spiffe://corp.defakto.security/corp-eks-01/ns/temporal/sa/temporal-server/component/frontend-tls",
		"spiffe://*/corp-eks-01/ns/temporal/sa/temporal-server/*",
		"spiffe://shadow.defakto.security/**/sa/temporal-server/**",
		"spiffe://*.internal.tld/**/cluster/k8s-cluster-name/**/sa/kafka/**",
		"spiffe://internal.tld/**/sa/*-event-sensor/",
	}
	for _, id := range valid {
		t.Run("valid "+id, func(t *testing.T) {
			c := &TLSConfig{Spiffe: &SPIFFEConfig{SocketPath: sock, PeerSpiffeIDs: []string{id}}}
			assert.NoError(t, ValidateTLSConfig(c))
		})
	}

	t.Run("several entries", func(t *testing.T) {
		c := &TLSConfig{Spiffe: &SPIFFEConfig{SocketPath: sock, PeerSpiffeIDs: valid}}
		assert.NoError(t, ValidateTLSConfig(c))
	})

	invalid := map[string]struct {
		ids  []string
		sock string
		want string
	}{
		"empty list":          {nil, sock, "needs at least one entry"},
		"no socket":           {[]string{valid[0]}, "", "socketPath must be an absolute path"},
		"relative socket":     {[]string{valid[0]}, "spire.sock", "absolute path"},
		"uppercase td":        {[]string{"spiffe://Corp.example/sa/x"}, sock, "trust domain"},
		"port in td":          {[]string{"spiffe://td:443/sa/x"}, sock, "trust domain"},
		"query":               {[]string{"spiffe://td/sa/x?y"}, sock, errPathSegment},
		"fragment":            {[]string{"spiffe://td/sa/x#y"}, sock, errPathSegment},
		"percent":             {[]string{"spiffe://td/sa/a%2Fb"}, sock, errPathSegment},
		"space":               {[]string{"spiffe://td/sa/a b"}, sock, errPathSegment},
		"dot dot":             {[]string{"spiffe://td/../x"}, sock, errPathSegment},
		"no scheme":           {[]string{"corp.defakto.security/ns/x"}, sock, "must start with spiffe://"},
		"https scheme":        {[]string{"https://corp.defakto.security/ns/x"}, sock, "must start with spiffe://"},
		"only wildcard":       {[]string{"spiffe://*"}, sock, errLiteralPart},
		"wildcard path":       {[]string{"spiffe://corp.defakto.security/*"}, sock, errLiteralPart},
		"wildcard segments":   {[]string{"spiffe://*/*/*"}, sock, errLiteralPart},
		"no trust domain":     {[]string{"spiffe:///ns/x"}, sock, "needs a trust domain"},
		"bad entry among ok":  {[]string{valid[0], "spiffe://*"}, sock, errLiteralPart},
		"trust domain only":   {[]string{"spiffe://corp.defakto.security"}, sock, errLiteralPart},
		"only double star":    {[]string{"spiffe://*/**"}, sock, errLiteralPart},
		"double star in td":   {[]string{"spiffe://**/sa/x"}, sock, "use *"},
		"double star in seg":  {[]string{"spiffe://td/sa/a**b"}, sock, "whole segment"},
		"triple star":         {[]string{"spiffe://td/sa/***"}, sock, "whole segment"},
		"empty segment":       {[]string{"spiffe://td/sa//x"}, sock, "empty path segment"},
		"trailing slash only": {[]string{"spiffe://corp.defakto.security/"}, sock, errLiteralPart},
	}
	for name, tc := range invalid {
		t.Run("invalid "+name, func(t *testing.T) {
			c := &TLSConfig{Spiffe: &SPIFFEConfig{SocketPath: tc.sock, PeerSpiffeIDs: tc.ids}}
			err := ValidateTLSConfig(c)
			assert.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
		})
	}

	t.Run("cannot combine with secrets or insecureSkipVerify", func(t *testing.T) {
		spiffe := &SPIFFEConfig{SocketPath: sock, PeerSpiffeIDs: valid}
		for name, c := range map[string]*TLSConfig{
			"caCertSecret":       {Spiffe: spiffe, CACertSecret: &corev1.SecretKeySelector{}},
			"clientCertSecret":   {Spiffe: spiffe, ClientCertSecret: &corev1.SecretKeySelector{}},
			"clientKeySecret":    {Spiffe: spiffe, ClientKeySecret: &corev1.SecretKeySelector{}},
			"insecureSkipVerify": {Spiffe: spiffe, InsecureSkipVerify: true},
			"enabled":            {Spiffe: spiffe, Enabled: true},
		} {
			err := ValidateTLSConfig(c)
			assert.Error(t, err, name)
			assert.Contains(t, err.Error(), "cannot be combined", name)
		}
	})
}
