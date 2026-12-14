package v1alpha1

import corev1 "k8s.io/api/core/v1"

// TLSConfig refers to TLS configuration. A client uses it to dial a server.
// A server uses it to accept callers.
type TLSConfig struct {
	// CACertSecret refers to the secret that contains the CA cert
	CACertSecret *corev1.SecretKeySelector `json:"caCertSecret,omitempty" protobuf:"bytes,1,opt,name=caCertSecret"`
	// ClientCertSecret refers to the secret that contains the client cert
	ClientCertSecret *corev1.SecretKeySelector `json:"clientCertSecret,omitempty" protobuf:"bytes,2,opt,name=clientCertSecret"`
	// ClientKeySecret refers to the secret that contains the client key
	ClientKeySecret *corev1.SecretKeySelector `json:"clientKeySecret,omitempty" protobuf:"bytes,3,opt,name=clientKeySecret"`
	// If true, skips creation of TLSConfig with certs and creates an empty TLSConfig. (Defaults to false)
	// +optional
	InsecureSkipVerify bool `json:"insecureSkipVerify,omitempty" protobuf:"varint,4,opt,name=insecureSkipVerify"`
	// Enabled indicates if TLS is enabled. Added for compatibility proposes for Brokers that needs TLS without key authentication
	// +optional
	Enabled bool `json:"enabled,omitempty" protobuf:"varint,5,opt,name=enabled"`
	// Spiffe configures TLS with short-lived SPIFFE X.509 SVIDs from the Workload API.
	// It cannot be combined with the Secret fields, enabled or insecureSkipVerify.
	// The runtime does not use it yet, so setting it makes TLS setup fail.
	// +optional
	Spiffe *SPIFFEConfig `json:"spiffe,omitempty" protobuf:"bytes,6,opt,name=spiffe"`
}

// SPIFFEConfig configures TLS with SVIDs from the SPIFFE Workload API.
// Our own identity and the trust bundle come from the Workload API.
type SPIFFEConfig struct {
	// SocketPath is the absolute path of the Workload API socket.
	SocketPath string `json:"socketPath" protobuf:"bytes,1,opt,name=socketPath"`
	// PeerSpiffeIDs lists the SPIFFE IDs we accept on the other side of the connection.
	// When we dial out, it checks the server. When we accept calls, it checks the client.
	// The peer passes if it matches any entry, and the whole ID must match.
	// In an entry, `*` matches any characters inside one path segment, never `/`.
	// A segment that is exactly `**` matches zero or more whole segments.
	// A trailing `/` is ignored. An entry with no wildcard is an exact match.
	// The trust domain may use `*`. Only lower case letters, digits, `.`, `-` and `_` are allowed there.
	// Path segments also allow upper case letters. `.` and `..` segments are not allowed.
	PeerSpiffeIDs []string `json:"peerSpiffeIds" protobuf:"bytes,2,rep,name=peerSpiffeIds"`
}
